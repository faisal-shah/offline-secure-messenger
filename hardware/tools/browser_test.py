"""Check local navigation, the P63 viewer and interactive reports offline."""
from pathlib import Path
import sys
import json
import os
import shutil

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root/'mechanical/tools'))
from shots import launch,sync_playwright,tmp

def main():
    issues, requests = [], []
    with sync_playwright() as s:
        browser=launch(s)
        p=browser.new_page(offline=True,reduced_motion='reduce',viewport={'width':1420,'height':990})
        p.on('pageerror',lambda e: issues.append(str(e)))
        p.on('request',lambda e: requests.append(e.url) if e.url.startswith('http') else None)
        p.goto((root/'index.html').as_uri(),wait_until='load')
        assert not issues,issues
        p.screenshot(path=str(tmp/'review.png'))
        for width in (390,760,1024,1420):
            p.set_viewport_size({'width':width,'height':916})
            for selector,count in [('#viewtabs button',7),('#patch button',6)]:
                items=p.locator(selector)
                assert items.count()==count
                for item in items.all():
                    item.evaluate('e=>e.click()')
                    assert item.get_attribute('aria-pressed')=='true'
                    assert p.evaluate('document.documentElement.scrollWidth<=innerWidth+1'),width
            assert p.evaluate('Array.from(document.images).every(i=>i.naturalWidth>0)')
        p.locator('[data-key="link"]').last.evaluate('e=>e.click()')
        assert p.locator('#peak').text_content()=='115 µm'
        p.locator('#fem').screenshot(path=str(tmp/'study.png'))
        def setval(name,v):
            p.locator('#'+name).evaluate('(e,v)=>{e.value=v;e.dispatchEvent(new Event("input",{bubbles:true}))}',v)
        setval('load',50)
        assert p.locator('#peak').text_content()=='58 µm'
        p.locator('#grid').check()
        p.locator('#free').check()
        assert p.locator('#peakB').text_content()=='0 µm'
        setval('load',200)
        assert 'contact' in p.locator('#caution').text_content()
        assert all(p.locator('#'+k).text_content()=='0.30 mm' for k in ('aShim','bShim'))
        setval('depA','1.75')
        assert p.locator('#aShim').text_content()=='0.35 mm'
        setval('stroke',95)
        assert p.locator('#pads').text_content().count('Open')==4
        for source,count in [('pins',76),('flex',39),('smts',33),('checks',len(p.evaluate('data.checks'))),('parts',148)]:
            p.select_option('#dataset',value=source)
            assert p.locator('#lookup tbody tr').count()==count
        p.fill('#query','C5190917')
        assert p.locator('#lookup tbody tr').count()==1
        assert '$455.37' in p.locator('#total').text_content()
        p.goto((root/'mechanical/outputs/OSM-P63.html').as_uri())
        p.wait_for_selector('#view[data-leaves="196"]',timeout=45000)
        for view in ('front','profile','back','board','open','link','inside'):
            p.locator('[data-go="'+view+'"]').first.evaluate('e=>e.click()')
        setval('amount',21)
        assert p.locator('#val').text_content()=='21%'
        p.locator('#query').fill('U4 - RF')
        assert p.locator('#list .entry').count()>=1
        browser.close()
    assert not issues and not requests,(issues,requests)
    print('Passed offline review, four viewport widths, all six load patches, data browser and 196-part viewer')

if __name__=='__main__':
    main()
