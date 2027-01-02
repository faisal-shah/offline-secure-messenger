"""Browser acceptance and photos from the exploded assembly. Run in hardware/."""
import os,json,io,base64
from PIL import Image
from pathlib import Path
from playwright.sync_api import sync_playwright
here=Path(__file__).resolve().parents[1]
tmp=here.parent/'build/stiffness/browser'
tmp.mkdir(exist_ok=True,parents=True)
env={**os.environ,**{k:str(tmp) for k in ['APPDATA','LOCALAPPDATA','HOME','TEMP','TMP','XDG_CONFIG_HOME']}}
def launch(s):
    return s.chromium.launch(channel='chrome',headless=True,env=env,args=['--no-first-run','--disable-background-networking','--enable-unsafe-swiftshader'])
def shoot(p,name):
    raw=p.locator('#view canvas').first.evaluate("s=>s.toDataURL().split(',')[1]")
    img=Image.open(io.BytesIO(base64.b64decode(raw))).convert('RGBA')
    x,y,r,b=img.getbbox()
    assert min(x,y,img.width-r,img.height-b)>0,(name,x,y,r,b)
    img=img.crop((x,y,r,b))
    img.thumbnail((1250,1024),Image.Resampling.LANCZOS)
    (here/'preview').mkdir(exist_ok=True)
    img.save(here/'preview'/(name+'.webp'),quality=93,method=4)
    print(name,img.size,flush=True)
def capture():
    with sync_playwright() as run:
        browser=launch(run)
        errors=[]
        for code,leaves in [('P63',200)]:
            page=browser.new_page(viewport=dict(width=1670,height=1250),offline=True,reduced_motion='reduce')
            page.on('pageerror',lambda e:errors.append(str(e)))
            page.goto((here/'outputs'/f'OSM-{code}.html').as_uri())
            page.wait_for_selector(f'#view[data-leaves="{leaves}"]',timeout=45000)
            for view in ['front','back','open','inside','profile','board','link']:
                page.locator('[data-go="'+view+'"]').first.evaluate('e=>e.click()')
                page.wait_for_timeout(260)
                shoot(page,code+view)
                if view=='inside':
                    page.locator('#amount').evaluate("i=>{i.value=15;i.dispatchEvent(new Event('input'))}")
                    assert page.locator('#val').text_content()=='15%'
                    page.wait_for_timeout(200)
                    shoot(page,code+'stack')
                    page.locator('#query').fill('U4 - RF')
                    assert page.locator('#list .entry').count()>=1
            page.close()
        browser.close()
        assert not errors,errors
if __name__=='__main__':capture()
