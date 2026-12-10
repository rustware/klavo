// Fetches a page of this site as soon as its link is hovered, touched or focused, so the
// click opens it from the browser cache (public/_headers lets browsers keep pages for 30 s).
// This uses fetch() instead of <link rel="prefetch">: Firefox skips those when its
// network.prefetch-next setting is off, which uBlock Origin and hardened profiles do.
const fetched = new Set([location.pathname]);

function prefetch(event) {
  if (navigator.connection?.saveData) return;
  const link = event.target instanceof Element ? event.target.closest('a[href]') : null;
  if (!link || link.origin !== location.origin || link.target || link.hasAttribute('download')) return;
  // Only pages: skip files such as /robots.txt.
  if (/\.[a-z0-9]+$/i.test(link.pathname)) return;
  if (fetched.has(link.pathname)) return;
  fetched.add(link.pathname);
  fetch(link.pathname, { priority: 'low' }).catch(() => {});
}

document.addEventListener('pointerover', prefetch, { passive: true });
document.addEventListener('touchstart', prefetch, { passive: true });
document.addEventListener('focusin', prefetch);
