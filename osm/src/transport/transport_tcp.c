/**
 * TCP transport implementation for desktop simulator.
 * OSM listens on a TCP port; CA(s) connect as clients.
 *
 * TCP framing: [4 bytes msg_len][2 bytes char_uuid][packet_data]
 * Fragmentation: [1 byte flags][2 bytes seq][payload]
 */
#include "transport.h"
#include "../hal/hal_log.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>

#define TCP_FRAME_HEADER_SIZE 6

static void set_nonblocking(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

void transport_init(transport_t *t, uint16_t port)
{
    memset(t, 0, sizeof(*t));
    t->server_fd = -1;
    t->port = port;
    for (int i = 0; i < TRANSPORT_MAX_CLIENTS; i++) {
        t->clients[i].fd = -1;
        t->clients[i].state = CLIENT_DISCONNECTED;
    }
}

bool transport_start(transport_t *t)
{
    t->server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (t->server_fd < 0) {
        hal_log("Transport", "socket() failed");
        return false;
    }

    int opt = 1;
    setsockopt(t->server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    set_nonblocking(t->server_fd);

    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
        .sin_port = htons(t->port),
    };

    if (bind(t->server_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        hal_log("Transport", "bind() failed");
        close(t->server_fd);
        t->server_fd = -1;
        return false;
    }

    if (listen(t->server_fd, TRANSPORT_MAX_CLIENTS) < 0) {
        hal_log("Transport", "listen() failed");
        close(t->server_fd);
        t->server_fd = -1;
        return false;
    }

    t->running = true;
    {
        char msg[48];
        snprintf(msg, sizeof(msg), "Listening on port %d", t->port);
        hal_log("Transport", msg);
    }
    return true;
}

bool transport_stop(transport_t *t)
{
    if (!t) return false;
    for (int i = 0; i < TRANSPORT_MAX_CLIENTS; i++) {
        if (t->clients[i].fd >= 0) {
            close(t->clients[i].fd);
            t->clients[i].fd = -1;
        }
        t->clients[i].state = CLIENT_DISCONNECTED;
        t->clients[i].rx_active = false;
        t->clients[i].rx_len = 0;
        t->clients[i].rx_expected_len = 0;
        t->clients[i].tcp_buf_len = 0;
        t->clients[i].tx_len = 0;
    }
    if (t->server_fd >= 0) {
        close(t->server_fd);
        t->server_fd = -1;
    }
    t->running = false;
    return true;
}

static int find_free_slot(transport_t *t)
{
    for (int i = 0; i < TRANSPORT_MAX_CLIENTS; i++) {
        if (t->clients[i].state == CLIENT_DISCONNECTED)
            return i;
    }
    return -1;
}

static void disconnect_client(transport_t *t, int idx)
{
    if (idx < 0 || idx >= TRANSPORT_MAX_CLIENTS) return;
    transport_client_t *c = &t->clients[idx];
    if (c->state == CLIENT_DISCONNECTED) return;
    if (c->fd >= 0) {
        close(c->fd);
        c->fd = -1;
    }
    c->state = CLIENT_DISCONNECTED;
    c->rx_active = false;
    c->rx_len = 0;
    c->rx_expected_len = 0;
    c->tcp_buf_len = 0;
    c->tx_len = 0;
    c->stream_max_frame = 0;
    c->stream_window = 0;
    {
        char msg[32];
        snprintf(msg, sizeof(msg), "Client %d disconnected", idx);
        hal_log("Transport", msg);
    }
    if (t->callbacks.on_disconnect)
        t->callbacks.on_disconnect(idx);
}

static void accept_new_clients(transport_t *t)
{
    struct sockaddr_in caddr;
    socklen_t clen = sizeof(caddr);
    int cfd = accept(t->server_fd, (struct sockaddr *)&caddr, &clen);
    if (cfd < 0) return;

    int slot = find_free_slot(t);
    if (slot < 0) {
        close(cfd);
        hal_log("Transport", "Rejected connection (no slots)");
        return;
    }

    set_nonblocking(cfd);
    int opt = 1;
    setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &opt, sizeof(opt));

    transport_client_t *c = &t->clients[slot];
    memset(c, 0, sizeof(*c));
    c->fd = cfd;
    c->state = CLIENT_CONNECTED;
    c->stream_max_frame = 1024;
    c->stream_window = 32768;
    snprintf(c->name, sizeof(c->name), "CA-%d", slot);

    {
        char msg[32];
        snprintf(msg, sizeof(msg), "Client %d connected", slot);
        hal_log("Transport", msg);
    }
    if (t->callbacks.on_connect)
        t->callbacks.on_connect(slot);
}

/* Flush queued outgoing bytes. Returns false if the client was disconnected. */
static bool flush_tx(transport_t *t, int idx)
{
    transport_client_t *c = &t->clients[idx];
    while (c->tx_len > 0) {
        ssize_t n = send(c->fd, c->tx_buf, c->tx_len, MSG_NOSIGNAL);
        if (n > 0) {
            if ((size_t)n == c->tx_len) {
                c->tx_len = 0;
            } else {
                memmove(c->tx_buf, c->tx_buf + n, c->tx_len - (size_t)n);
                c->tx_len -= (size_t)n;
            }
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return true;
        disconnect_client(t, idx);
        return false;
    }
    return true;
}

static void flush_all_tx(transport_t *t)
{
    for (int i = 0; i < TRANSPORT_MAX_CLIENTS; i++) {
        if (t->clients[i].state == CLIENT_CONNECTED && t->clients[i].tx_len > 0)
            flush_tx(t, i);
    }
}

/* Read TCP frames from a client (handles partial frames across reads) */
static void read_client(transport_t *t, int idx)
{
    transport_client_t *c = &t->clients[idx];

    size_t space = sizeof(c->tcp_buf) - c->tcp_buf_len;
    if (space == 0) {
        /* Cannot make progress parsing an oversized/incomplete frame. */
        disconnect_client(t, idx);
        return;
    }

    ssize_t n = recv(c->fd, c->tcp_buf + c->tcp_buf_len, space, 0);
    if (n <= 0) {
        if (n < 0 && errno == EINTR) return;
        if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
            disconnect_client(t, idx);
        }
        return;
    }

    c->tcp_buf_len += (size_t)n;

    /* Parse complete TCP frames: [4B len][2B uuid][data...] */
    size_t pos = 0;
    while (pos + TCP_FRAME_HEADER_SIZE <= c->tcp_buf_len) {
        uint32_t msg_len_be;
        uint16_t uuid_be;
        memcpy(&msg_len_be, c->tcp_buf + pos, 4);
        memcpy(&uuid_be, c->tcp_buf + pos + 4, 2);
        uint32_t msg_len = ntohl(msg_len_be);
        uint16_t char_uuid = ntohs(uuid_be);

        if (msg_len > TRANSPORT_MAX_MSG_SIZE) {
            /* Invalid framing: disconnect rather than desynchronise/reset. */
            disconnect_client(t, idx);
            return;
        }
        if (pos + TCP_FRAME_HEADER_SIZE + (size_t)msg_len > c->tcp_buf_len)
            break;

        pos += TCP_FRAME_HEADER_SIZE;
        if (char_uuid == CHAR_UUID_FW)
            transport_process_stream(t, idx, char_uuid,
                                     c->tcp_buf + pos, msg_len);
        else
            transport_process_fragment(t, idx, char_uuid,
                                       c->tcp_buf + pos, msg_len);
        pos += msg_len;
        if (c->state != CLIENT_CONNECTED) return;
    }

    if (pos > 0) {
        size_t remaining = c->tcp_buf_len - pos;
        if (remaining > 0)
            memmove(c->tcp_buf, c->tcp_buf + pos, remaining);
        c->tcp_buf_len = remaining;
    }
}

void transport_poll(transport_t *t)
{
    if (!t->running) return;

    flush_all_tx(t);

    /* Use select with zero timeout for non-blocking poll */
    fd_set rfds;
    FD_ZERO(&rfds);
    int maxfd = t->server_fd;
    FD_SET(t->server_fd, &rfds);

    for (int i = 0; i < TRANSPORT_MAX_CLIENTS; i++) {
        if (t->clients[i].state == CLIENT_CONNECTED) {
            FD_SET(t->clients[i].fd, &rfds);
            if (t->clients[i].fd > maxfd) maxfd = t->clients[i].fd;
        }
    }

    struct timeval tv = {0, 0};
    int ret = select(maxfd + 1, &rfds, NULL, NULL, &tv);
    if (ret <= 0) return;

    if (FD_ISSET(t->server_fd, &rfds))
        accept_new_clients(t);

    for (int i = 0; i < TRANSPORT_MAX_CLIENTS; i++) {
        if (t->clients[i].state == CLIENT_CONNECTED &&
            FD_ISSET(t->clients[i].fd, &rfds)) {
            read_client(t, i);
        }
    }
    flush_all_tx(t);
}

bool transport_can_send(transport_t *t, int client_idx, size_t wire_bytes)
{
    if (!t || client_idx < 0 || client_idx >= TRANSPORT_MAX_CLIENTS)
        return false;
    transport_client_t *c = &t->clients[client_idx];
    if (c->state != CLIENT_CONNECTED) return false;
    if (wire_bytes > sizeof(c->tx_buf)) return false;
    return c->tx_len + wire_bytes <= sizeof(c->tx_buf);
}

/* Queue a complete TCP frame and try to flush as much as possible. A frame is
 * never split across the buffer boundary, so a partial write cannot corrupt
 * the stream. Returns false only if the frame cannot be queued or the socket
 * failed (in which case the client is disconnected). */
bool transport_send_raw(transport_t *t, int client_idx,
                        uint16_t char_uuid,
                        const uint8_t *data, size_t len)
{
    if (!t || client_idx < 0 || client_idx >= TRANSPORT_MAX_CLIENTS) return false;
    transport_client_t *c = &t->clients[client_idx];
    if (c->state != CLIENT_CONNECTED) return false;
    if (!data && len) return false;
    if (len > TRANSPORT_MAX_MSG_SIZE) return false;

    size_t frame_size = TCP_FRAME_HEADER_SIZE + len;
    if (c->tx_len + frame_size > sizeof(c->tx_buf)) return false;

    uint32_t msg_len_be = htonl((uint32_t)len);
    uint16_t uuid_be = htons(char_uuid);
    uint8_t *dst = c->tx_buf + c->tx_len;
    memcpy(dst, &msg_len_be, 4);
    memcpy(dst + 4, &uuid_be, 2);
    if (len) memcpy(dst + TCP_FRAME_HEADER_SIZE, data, len);
    c->tx_len += frame_size;

    return flush_tx(t, client_idx);
}

/* TCP transport only provides init, start, stop, poll, and send_raw.
 * All other transport_* functions (send_message, broadcast, connected_count,
 * set_callbacks, compute_msg_id, send_ack, process_fragment) are in
 * transport_common.c shared by all backends. */

/* TCP is not bandwidth constrained by a BLE connection interval. */
void transport_set_fast_link(transport_t *t, int client_idx, bool enable)
{
    (void)t;
    (void)client_idx;
    (void)enable;
}

/* Power-saving advertising is firmware-NimBLE-specific. */
void transport_set_power_saving(transport_t *t, bool enabled, bool advertise)
{
    (void)t;
    (void)enabled;
    (void)advertise;
}

void transport_refresh_device_name(transport_t *t)
{
    (void)t;
}
