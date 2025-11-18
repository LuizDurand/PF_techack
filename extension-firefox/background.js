const DEFAULTS = { api: "http://localhost:8000", sensitivity: 70, whitelist: [] };

function getCfg(){
  return new Promise(res=>browser.storage.local.get(DEFAULTS).then(cfg=>res(Object.assign({}, DEFAULTS, cfg))));
}

async function check(url){
  const cfg = await getCfg();
  if(cfg.whitelist.some(w=>url.includes(w))) return null;
  try{
    const r = await fetch(`${cfg.api}/analyze?url=${encodeURIComponent(url)}`);
    const j = await r.json();
    if(j.score >= cfg.sensitivity){
      browser.notifications.create({
        type: "basic",
        iconUrl: "",
        title: "PhishGuard alerta",
        message: `Risco ${j.score} (${j.label}) para ${j.url}`
      });
      // Para bloqueio preventivo: devolver {cancel: true}
      // return {cancel: true};
    }
    return null;
  }catch(e){ return null; }
}

browser.webRequest.onBeforeRequest.addListener(
  async (details)=>{
    const res = await check(details.url);
    return res || {};
  },
  {urls: ["<all_urls>"]},
  ["blocking"]
);

// Menu de contexto para checar link antes do clique
browser.contextMenus.create({id: "phishguard-scan", title: "Verificar link (PhishGuard)", contexts: ["link"]});

browser.contextMenus.onClicked.addListener(async(info)=>{
  if(info.menuItemId === "phishguard-scan" && info.linkUrl){
    await check(info.linkUrl);
  }
});
