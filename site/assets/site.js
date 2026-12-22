(function () {
  var a11yBadge = document.getElementById('a11y-badge');
  var a11yLabel = document.getElementById('a11y-badge-label');
  var a11yStatus = document.getElementById('a11y-status');

  function applyContrast(isHigh, announce) {
    document.body.classList.toggle('a11y-high-contrast', isHigh);
    if (a11yBadge) {
      a11yBadge.setAttribute('aria-pressed', String(isHigh));
    }
    if (a11yLabel) {
      a11yLabel.textContent = isHigh ? 'A11Y: HIGH-CONTRAST' : 'A11Y: WCAG-AA';
    }
    if (announce && a11yStatus) {
      a11yStatus.textContent = isHigh
        ? 'High-contrast Lip Gloss terminal mode enabled.'
        : 'Standard Lip Gloss terminal mode restored.';
    }
  }

  try {
    if (window.localStorage.getItem('kleidi-a11y-contrast') === 'true') {
      applyContrast(true, false);
    }
  } catch (_) {}

  if (a11yBadge) {
    a11yBadge.addEventListener('click', function () {
      var next = !document.body.classList.contains('a11y-high-contrast');
      applyContrast(next, true);
      try {
        window.localStorage.setItem('kleidi-a11y-contrast', String(next));
      } catch (_) {}
    });
  }

  // Responsive navigation bar using ResizeObserver + native popover sync
  var header = document.querySelector('.site-header');
  var inner = header ? header.querySelector('.header-inner') : null;
  var menu = header ? header.querySelector('#site-menu') : null;
  var menuBtn = header ? header.querySelector('.menu-button') : null;

  function syncNavLayout() {
    if (!header || !inner || !menu || !menuBtn) return;
    var wasOpen = false;
    try {
      wasOpen = !header.classList.contains('is-wide') && menu.matches(':popover-open');
    } catch (_) {}

    header.classList.add('is-measuring', 'is-wide');
    menu.removeAttribute('popover');
    var fits = inner.scrollWidth <= inner.clientWidth + 1;
    header.classList.toggle('is-wide', fits);
    if (!fits) {
      menu.setAttribute('popover', 'auto');
      if (wasOpen && typeof menu.showPopover === 'function') {
        try { menu.showPopover(); } catch (_) {}
      }
    }
    requestAnimationFrame(function () {
      header.classList.remove('is-measuring');
    });
  }

  if (header && inner && typeof ResizeObserver !== 'undefined') {
    var navObserver = new ResizeObserver(syncNavLayout);
    navObserver.observe(header);
    syncNavLayout();
  } else if (header) {
    header.classList.add('is-wide');
    if (menu) menu.removeAttribute('popover');
  }

  // Folder-tab controller with hidden="until-found" and beforematch sync
  function initTabs(root) {
    var group = root.getAttribute('data-tabs');
    var tablist = root.querySelector('[role="tablist"][data-tab-group="' + group + '"]');
    if (!tablist) return null;

    var tabs = Array.from(tablist.querySelectorAll('[role="tab"]'));
    var panels = Array.from(root.querySelectorAll('[role="tabpanel"][data-panel-group="' + group + '"]'));

    function activateTab(selectedTab, shouldFocus) {
      tabs.forEach(function (tab) {
        var isSelected = tab === selectedTab;
        tab.setAttribute('aria-selected', String(isSelected));
        tab.setAttribute('tabindex', isSelected ? '0' : '-1');
      });

      panels.forEach(function (panel) {
        var matches = panel.getAttribute('aria-labelledby') === selectedTab.id;
        if (matches) {
          panel.removeAttribute('hidden');
          if (!panel.querySelector('a, button, input, select, textarea')) {
            panel.setAttribute('tabindex', '0');
          } else {
            panel.removeAttribute('tabindex');
          }
        } else {
          panel.setAttribute('hidden', 'until-found');
          panel.removeAttribute('tabindex');
        }
      });

      selectedTab.scrollIntoView({ block: 'nearest', inline: 'nearest' });
      if (shouldFocus) {
        selectedTab.focus();
      }
    }

    tabs.forEach(function (tab, index) {
      tab.addEventListener('click', function () {
        activateTab(tab, false);
      });

      tab.addEventListener('keydown', function (event) {
        var nextIndex = null;
        if (event.key === 'ArrowRight') {
          nextIndex = (index + 1) % tabs.length;
        } else if (event.key === 'ArrowLeft') {
          nextIndex = (index - 1 + tabs.length) % tabs.length;
        } else if (event.key === 'Home') {
          nextIndex = 0;
        } else if (event.key === 'End') {
          nextIndex = tabs.length - 1;
        }

        if (nextIndex !== null) {
          event.preventDefault();
          activateTab(tabs[nextIndex], true);
        }
      });
    });

    root.addEventListener('beforematch', function (event) {
      var matchedPanel = event.target.closest('[role="tabpanel"][data-panel-group="' + group + '"]');
      if (!matchedPanel) return;
      var tabId = matchedPanel.getAttribute('aria-labelledby');
      var matchedTab = tabs.find(function (t) { return t.id === tabId; });
      if (matchedTab) {
        activateTab(matchedTab, false);
      }
    });

    return { tabs: tabs, activateTab: activateTab };
  }

  document.querySelectorAll('[data-tabs]').forEach(initTabs);

  // Copy code snippet buttons
  document.querySelectorAll('.code-copy-btn').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var block = btn.closest('.code-block');
      var codeEl = block ? block.querySelector('pre code') : null;
      if (!codeEl) return;
      var text = codeEl.textContent || '';
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () {
          var prev = btn.textContent;
          btn.textContent = 'Copied';
          if (a11yStatus) {
            a11yStatus.textContent = 'Command snippet copied to clipboard.';
          }
          window.setTimeout(function () { btn.textContent = prev; }, 1600);
        }).catch(function () {});
      }
    });
  });
})();
