// Independent, read-only DOM event counter for the original three-screen run.
// Do not record the URLs, page tokens, form values, addresses or keys.
if (process.argv[1]?.endsWith("/journey_26.cjs") && process.env.EVENT_DIR) {
  const fs = require("node:fs"),
    { chromium } = require("playwright");
  const launch = chromium.launch.bind(chromium);
  chromium.launch = async (options) => {
    const browser = await launch(options);
    const create = browser.newContext.bind(browser);
    let index = 0;
    browser.newContext = async (config) => {
      const ctx = await create(config);
      const role = ["operator", "customer", "signer", "operator-restart"][
        index++
      ];
      const file =
        process.env.EVENT_DIR + "/" + config.viewport.width + ".jsonl";
      await ctx.exposeFunction("recordControl", (row) =>
        fs.appendFileSync(file, JSON.stringify({ role, ...row }) + "\n"),
      );
      await ctx.addInitScript(() => {
        const record = (e) => {
          const el = e.target.closest("button,input,textarea,select,summary,a");
          if (!e.isTrusted || !el) return;
          if (
            e.type === "click" &&
            el.matches("input:not([type=checkbox]),textarea,select")
          )
            return;
          if (
            e.type === "input" &&
            !el.matches("input:not([type=checkbox]),textarea,select")
          )
            return;
          window.recordControl({
            event: e.type,
            control: el.id || el.tagName,
            scope: el.closest("form,details")?.id || "",
            type: el.type || "",
          });
        };
        document.addEventListener("click", record, true);
        document.addEventListener("input", record, true);
      });
      return ctx;
    };
    return browser;
  };
}
