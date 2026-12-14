"""First screen of the public demo.

A free Render web service can take about a minute to answer after it has
slept. This page is the response for ``GET /``: a few kilobytes, with the CSS
inlined, so the frame has something to read as soon as the process is up. It
then opens the live with/without comparison.
"""

from __future__ import annotations

# Hash is kept by the browser; the product page's "try" section is the comparison.
DESTINATION = "/product/#try"

_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AgentTaint · Loading the live comparison</title>
<link rel="prefetch" href="/product/">
<noscript><meta http-equiv="refresh" content="2;url={{DEST}}"></noscript>
<style>
  :root { color-scheme: dark; }
  body {
    margin: 0; min-height: 100vh; display: grid; place-items: center;
    background: #070b14; color: #e8eef6;
    font: 16px/1.5 ui-sans-serif, system-ui, sans-serif;
  }
  main { width: min(34rem, calc(100% - 2.5rem)); }
  .mark {
    margin: 0; color: #22d3ee; font-weight: 700; letter-spacing: 0.06em;
    text-transform: uppercase; font-size: 0.78rem;
  }
  h1 { font-size: 1.7rem; line-height: 1.2; margin: 0.4rem 0 0.7rem; }
  p { margin: 0.45rem 0; color: #93a4b8; }
  a { color: #22d3ee; }
  .links { margin-top: 1rem; }
  .bar {
    height: 4px; margin-top: 1.3rem; background: #243041;
    border-radius: 99px; overflow: hidden;
  }
  .bar > span {
    display: block; height: 100%; width: 35%; background: #22d3ee;
    border-radius: 99px; animation: slide 1.1s ease-in-out infinite;
  }
  @keyframes slide {
    0% { transform: translateX(-120%); }
    100% { transform: translateX(340%); }
  }
  @media (prefers-color-scheme: light) {
    body { background: #f6f8fb; color: #0b1220; }
    p { color: #3a4659; }
    .mark, a { color: #0e7490; }
    .bar { background: #dbe2ec; }
    .bar > span { background: #0e7490; }
  }
  @media (prefers-reduced-motion: reduce) {
    .bar > span { animation: none; width: 100%; }
  }
</style>
</head>
<body>
<main>
  <p class="mark">AgentTaint</p>
  <h1>Loading the live comparison</h1>
  <p>The same mocked email, with the firewall and without it.
  The provenance graph is the next page over. Nothing is sent.</p>
  <p>If this frame was blank for a minute, the free server was waking up.
  It is up now.</p>
  <p class="links">
    <a href="{{DEST}}">Open the comparison</a>
    · <a href="/provenance/">Provenance graph</a>
  </p>
  <div class="bar" role="progressbar" aria-label="Loading the comparison"><span></span></div>
</main>
<script>
(function () {
  var dest = "{{DEST}}";
  var started = Date.now();
  var left = false;
  var timer = null;
  function go() {
    if (left) return;
    left = true;
    var wait = Math.max(0, 900 - (Date.now() - started));
    timer = setTimeout(function () { location.replace(dest); }, wait);
  }
  document.addEventListener("click", function (event) {
    var node = event.target;
    while (node && node.tagName !== "A") node = node.parentNode;
    if (!node) return;
    left = true;
    if (timer) clearTimeout(timer);
  });
  try {
    fetch("/product/", { credentials: "same-origin" }).then(go, go);
  } catch (err) {
    go();
  }
  setTimeout(go, 8000);
})();
</script>
</body>
</html>
"""


def render_boot_html() -> str:
    """Return the loading page. The destination is a fixed path, not a request value."""
    if "{{DEST}}" not in _TEMPLATE:
        raise RuntimeError("boot page template is missing its destination marker")
    return _TEMPLATE.replace("{{DEST}}", DESTINATION)
