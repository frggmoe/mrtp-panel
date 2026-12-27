// Reports the OK page URL to the panel-bound extension. The worker reads the
// cookies and returns a provider record; no account data is sent to other sites.
(() => {
  const send = () => chrome.runtime.sendMessage({
    op: 'ok-page',
    host: location.hostname,
    path: location.pathname,
    href: location.href,
  }).catch(() => {});
  send();
  const timer = setInterval(send, 1000);
  setTimeout(() => clearInterval(timer), 120000);
})();
