/* One shared sidebar for every page. Add  <script src="sidebar.js"></script>  inside <head>.
   Edit LINKS below to add/remove pages. */
(function () {
  var LINKS = [
    ['dashboard.html',   'Stats',       'fa-chart-bar'],
    ['leaderboard.html', 'Leaderboard', 'fa-trophy'],
    ['chat.html',        'Chat',        'fa-comments'],
    ['clans.html',       'Clans',       'fa-users'],
    ['market.html',      'Market',      'fa-store'],
    ['collection.html',  'Blooks',      'fa-book-open'],
    ['inventory.html',   'Inventory',   'fa-box-open'],
    ['bazaar.html',      'Bazaar',      'fa-hammer'],
    ['wheel.html',       'Wheel',       'fa-dharmachakra'],
    ['news.html',        'News',        'fa-newspaper'],
    ['credits.html',     'Credits',     'fa-heart'],
    ['settings.html',    'Settings',    'fa-cog']
  ];
  var SWORDS = '<svg viewBox="0 0 512 512"><path d="M96 32l176 176-24 24-44-44-84 84 36 36-24 24-36-36-44 44-28-28 44-44-36-36 24-24 36 36 84-84-44-44zM416 32l-96 96 32 32-60 60 24 24 60-60 32 32 96-96V32zM176 304l32 32-96 96-32-32z"/></svg>';

  var fa = document.createElement('link');
  fa.rel = 'stylesheet';
  fa.href = 'https://cdnjs.cloudflare.com/ajax/libs/font-awesome/5.15.4/css/all.min.css';
  document.head.appendChild(fa);

  function addAdminLink(nav, here) {
    if (!nav || nav.querySelector('a[href="admin.html"]')) return;
    var ad = document.createElement('a');
    ad.href = 'admin.html';
    if (here === 'admin.html') ad.className = 'active';
    var ai = document.createElement('span'); ai.className = 'ico';
    ai.innerHTML = '<i class="fas fa-user-shield"></i>';
    ad.append(ai, document.createTextNode('Admin'));
    var logout = nav.querySelector('a.logout');
    nav.insertBefore(ad, logout || null);
  }

  function build() {
    var nav = document.querySelector('.sidebar-nav');
    if (!nav) return;
    var here = location.pathname.split('/').pop() || 'index.html';
    nav.replaceChildren();
    LINKS.forEach(function (l) {
      var a = document.createElement('a');
      a.href = l[0];
      if (l[0] === here) a.className = 'active';
      var ico = document.createElement('span');
      ico.className = 'ico';
      if (l[2] === 'swords') ico.innerHTML = SWORDS;
      else { var i = document.createElement('i'); i.className = 'fas ' + l[2]; ico.appendChild(i); }
      a.append(ico, document.createTextNode(l[1]));
      nav.appendChild(a);
    });
    var user = (localStorage.getItem('currentUser') || '').trim().toLowerCase();
    if (user === 'ethan32' || user === 'oceanlet') addAdminLink(nav, here);

    // Keep the navigation scrollable when it grows, while the logout action remains last.
    nav.style.minHeight = '0';
    nav.style.flex = '1 1 auto';

    var out = document.createElement('a');
    out.href = 'login.html';
    out.className = 'logout';
    out.onclick = function (event) {
      if (event) event.preventDefault();
      var token = localStorage.getItem('jellyletOwnerToken') || '';
      try {
        localStorage.removeItem('currentUser');
        localStorage.removeItem('jellyletOwnerToken');
      } catch (e) {}
      // Fire the server-side logout before leaving; keepalive lets it finish during navigation.
      if (token) {
        try { fetch('/api/logout', { method: 'POST', headers: { Authorization: 'Bearer ' + token }, keepalive: true }); } catch (e) {}
      }
      location.replace('login.html');
    };
    var oi = document.createElement('span'); oi.className = 'ico';
    oi.innerHTML = '<i class="fas fa-sign-out-alt"></i>';
    out.append(oi, document.createTextNode('Logout'));
    nav.appendChild(out);

    // Admin pages still enforce permissions on the server; this only controls the sidebar link.
    // The server only recognizes the configured owner and Oceanlet as admins.
    // Their local username already adds the Admin link above, so don't make an
    // extra synchronous-account lookup on every page navigation. Keep a fallback
    // only for older sessions that have a token but no cached username.
    var token = localStorage.getItem('jellyletOwnerToken');
    if (token && !user) {
      fetch('/api/me', { headers: { Authorization: 'Bearer ' + token }, cache: 'no-store' })
        .then(function (response) { return response.ok ? response.json() : null; })
        .then(function (account) {
          if (account && account.isAdmin) addAdminLink(nav, here);
        })
        .catch(function () {});
    }

    // Warm the destination page while the player points at a sidebar item.
    // This keeps navigation instant without downloading every page up front.
    var warmed = Object.create(null);
    function warmPage(url) {
      if (!url || warmed[url] || url.indexOf('://') !== -1 || url.slice(0, 2) === '//' || url.charAt(0) === '#') return;
      warmed[url] = true;
      var hint = document.createElement('link');
      hint.rel = 'prefetch';
      hint.as = 'document';
      hint.href = url;
      document.head.appendChild(hint);
    }
    nav.querySelectorAll('a[href]').forEach(function (link) {
      if (link.classList.contains('logout')) return;
      link.addEventListener('pointerenter', function () { warmPage(link.getAttribute('href')); }, { once: true, passive: true });
      link.addEventListener('focus', function () { warmPage(link.getAttribute('href')); }, { once: true, passive: true });
      link.addEventListener('touchstart', function () { warmPage(link.getAttribute('href')); }, { once: true, passive: true });
    });
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', build); else build();
})();
