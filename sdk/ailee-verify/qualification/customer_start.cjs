"use strict";
const {chromium} = require("playwright");
const fs = require("node:fs"), path = require("node:path"), assert = require("node:assert/strict");
const {url, key, folder} = JSON.parse(fs.readFileSync(0, "utf8"));
(async()=>{
  const browser = await chromium.launch((process.env.AILEE_TEST_CHROME ? {executablePath:process.env.AILEE_TEST_CHROME,headless:true} : {channel:"chrome",headless:true}));
  try {
    const page = await browser.newPage({viewport:{width:390,height:844}});
    page.setDefaultTimeout(7500);
    const external=[], errors=[], posts=[];
    page.on("pageerror", e=>errors.push(e.message));
    await page.route("**/*",route=>{
      const req=route.request();
      if(new URL(req.url()).origin!==new URL(url).origin){
        external.push(new URL(req.url()).origin);
        return route.abort();
      }
      if(req.method()==="POST") posts.push(new URL(req.url()).pathname);
      return route.continue();
    });
    await page.goto(url);
    await page.locator("#setup").waitFor();
    assert(!new URL(page.url()).hash);
    await page.locator("#mode").selectOption("published");
    assert.match(await page.locator("#note").innerText(),/GitHub Pages/);
    await page.check("#consent");
    await page.locator("#mode").selectOption("private");
    assert(!await page.isChecked("#consent"));
    await page.fill("#provider",key);
    await page.locator("button").click();
    assert.deepEqual(posts,[]);
    await page.check("#consent");
    assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
    await page.screenshot({path:path.join(folder,"customer-selection.png"),fullPage:true});
    await page.locator("button").click();
    await page.getByText(/Return to Terminal/).waitFor();
    assert.deepEqual(posts,["/connect"]);
    assert.deepEqual(errors,[]);
    assert.deepEqual(external,[]);
  } finally {await browser.close();}
})().catch(e=>{console.error(e.message);process.exitCode=1});
