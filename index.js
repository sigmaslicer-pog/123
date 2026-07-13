import { join } from "node:path";
import { hostname } from "node:os";
import { createServer } from "node:http";
import express from "express";
import wisp from "wisp-server-node";

import { uvPath } from "@titaniumnetwork-dev/ultraviolet";
import { epoxyPath } from "@mercuryworkshop/epoxy-transport";
import { baremuxPath } from "@mercuryworkshop/bare-mux/node";

const app = express();

// ── Search suggestions ────────────────────────────────────────────────────
app.get("/suggestions", async (req, res) => {
    const q = req.query.q || "";
    try {
        const r = await fetch(`https://duckduckgo.com/ac/?q=${encodeURIComponent(q)}&type=list`);
        const data = await r.json();
        res.json(Array.isArray(data[1]) ? data[1] : []);
    } catch {
        res.json([]);
    }
});

// ── Server-side proxy ─────────────────────────────────────────────────────
app.get("/proxy", async (req, res) => {
    const rawUrl = req.query.url;
    if (!rawUrl) return res.status(400).send("Missing url parameter");

    let target;
    try { target = new URL(rawUrl); }
    catch { return res.status(400).send("Invalid URL"); }

    if (!["http:", "https:"].includes(target.protocol)) {
        return res.status(400).send("Protocol not allowed");
    }

    try {
        const upstream = await fetch(target.href, {
            headers: {
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.9",
                "Cache-Control": "no-cache",
            },
            redirect: "follow",
        });

        const finalUrl = upstream.url;
        const ct = upstream.headers.get("content-type") || "application/octet-stream";

        // Strip security headers that would break embedding
        const skipHeaders = new Set([
            "x-frame-options", "content-security-policy",
            "content-security-policy-report-only", "strict-transport-security",
            "cross-origin-opener-policy", "cross-origin-embedder-policy",
            "cross-origin-resource-policy",
        ]);
        for (const [k, v] of upstream.headers.entries()) {
            if (!skipHeaders.has(k.toLowerCase())) {
                try { res.setHeader(k, v); } catch {}
            }
        }
        res.setHeader("Access-Control-Allow-Origin", "*");
        res.setHeader("X-Proxied-Final-Url", finalUrl);

        if (ct.includes("text/html")) {
            const html = rewriteHtml(await upstream.text(), finalUrl);
            res.setHeader("Content-Type", "text/html; charset=utf-8");
            return res.send(html);
        }

        if (ct.includes("text/css")) {
            const css = rewriteCss(await upstream.text(), finalUrl);
            res.setHeader("Content-Type", ct);
            return res.send(css);
        }

        // Everything else — pass through as binary
        const buf = await upstream.arrayBuffer();
        res.setHeader("Content-Type", ct);
        return res.send(Buffer.from(buf));

    } catch (e) {
        const msg = e.message || String(e);
        res.status(502).send(`<!DOCTYPE html><html><head><title>Proxy Error</title></head>
<body style="background:#0d0d0d;color:#fff;font-family:sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;flex-direction:column;gap:10px">
<div style="font-size:40px">⚠️</div>
<h2 style="margin:0">Could not load page</h2>
<p style="color:#888;margin:0">${esc(msg)}</p>
<p style="color:#555;font-size:13px;margin:0">URL: ${esc(rawUrl)}</p>
</body></html>`);
    }
});

// ── HTML rewriting ────────────────────────────────────────────────────────
function px(url, base) {
    if (!url || url.startsWith("#") || url.startsWith("javascript:") ||
        url.startsWith("data:") || url.startsWith("blob:") ||
        url.startsWith("/proxy?")) return url;
    try {
        const abs = new URL(url, base);
        if (!["http:", "https:"].includes(abs.protocol)) return url;
        return "/proxy?url=" + encodeURIComponent(abs.href);
    } catch { return url; }
}

function rewriteHtml(html, base) {
    // Strip meta CSP
    html = html.replace(/<meta[^>]+http-equiv\s*=\s*["']?content-security-policy["']?[^>]*>/gi, "");

    // Replace/set base tag so the browser resolves relative resources
    if (/<base\b/i.test(html)) {
        html = html.replace(/<base\b[^>]*>/gi, `<base href="${base}">`);
    } else {
        html = html.replace(/(<head[^>]*>)/i, `$1<base href="${base}">`);
        if (!html.includes("<head")) {
            html = `<base href="${base}">` + html;
        }
    }

    // Rewrite href / src / action / data (but not inline-event handlers)
    html = html.replace(
        /((?:href|src|action|data)\s*=\s*)(["'])([^"']*)\2/gi,
        (m, attr, q, url) => {
            const rw = px(url, base);
            return rw !== url ? attr + q + rw + q : m;
        }
    );

    // Rewrite srcset
    html = html.replace(/srcset\s*=\s*(["'])([^"']*)\1/gi, (m, q, srcset) => {
        const parts = srcset.split(",").map(part => {
            const [u, ...desc] = part.trim().split(/\s+/);
            const rw = px(u, base);
            return [rw, ...desc].join(" ");
        });
        return `srcset=${q}${parts.join(", ")}${q}`;
    });

    // Navigation interceptor script
    const interceptor = `<script>(function(){
var BASE=${JSON.stringify(base)};
function pxUrl(u){
  if(!u||u.startsWith('#')||u.startsWith('javascript:')||u.startsWith('data:')||u.startsWith('blob:'))return u;
  try{return'/proxy?url='+encodeURIComponent(new URL(u,BASE).href);}catch{return u;}
}
document.addEventListener('click',function(e){
  var a=e.target.closest('a[href]');
  if(!a)return;
  var h=a.getAttribute('href');
  if(!h||h.startsWith('#')||h.startsWith('javascript:')||h.startsWith('/proxy?'))return;
  e.preventDefault();e.stopPropagation();
  var pu=pxUrl(h);
  if(window.parent&&window.parent!==window){
    try{window.parent.postMessage({type:'nmhub-nav',url:new URL(h,BASE).href},'*');}catch{}
  } else { location.href=pu; }
},true);
document.addEventListener('submit',function(e){
  var f=e.target;
  var a=f.getAttribute('action')||BASE;
  try{f.setAttribute('action','/proxy?url='+encodeURIComponent(new URL(a,BASE).href));}catch{}
},true);
})();</script>`;

    if (html.includes("</head>")) {
        html = html.replace("</head>", interceptor + "</head>");
    } else if (html.includes("<body")) {
        html = html.replace(/<body[^>]*>/, m => m + interceptor);
    } else {
        html += interceptor;
    }

    return html;
}

function rewriteCss(css, base) {
    return css.replace(/url\(\s*(['"]?)([^'")]+)\1\s*\)/gi, (m, q, url) => {
        const rw = px(url, base);
        return rw !== url ? `url(${q}${rw}${q})` : m;
    });
}

function esc(s) {
    return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

// ── Static files ──────────────────────────────────────────────────────────
app.use(express.static("./public"));
app.use("/uv/", express.static(uvPath));
app.use("/epoxy/", express.static(epoxyPath));
app.use("/baremux/", express.static(baremuxPath));

app.use((req, res) => res.status(404).send("Not found"));

// ── HTTP + WS server ──────────────────────────────────────────────────────
const server = createServer();

server.on("request", (req, res) => {
    app(req, res);
});

server.on("upgrade", (req, socket, head) => {
    if (req.url.endsWith("/wisp/")) {
        wisp.routeRequest(req, socket, head);
    } else {
        socket.end();
    }
});

const port = parseInt(process.env.PORT || "5000");

server.listen({ port }, () => {
    console.log(`Listening on:`);
    console.log(`\thttp://localhost:${port}`);
    console.log(`\thttp://${hostname()}:${port}`);
    console.log(`\thttp://0.0.0.0:${port}`);
});

process.on("SIGINT",  () => { server.close(); process.exit(0); });
process.on("SIGTERM", () => { server.close(); process.exit(0); });
