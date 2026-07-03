/**
 * Multi-IdP FedCM (Federated Credential Management) Relying Party Application
 * Single FedCM API Call with Google and Meta (Facebook) IdP Configurations
 */

(function () {
  'use strict';

  // Fixed Client ID placeholders for local RP demo
  const DEFAULT_GOOGLE_CLIENT_ID = 'fake_client_id';
  const DEFAULT_META_APP_ID = 'fake_client_id';
  
  // DOM Elements
  const triggerMultiIdpPromptBtn = document.getElementById('triggerMultiIdpPromptBtn');
  const triggerGoogleOnlyBtn = document.getElementById('triggerGoogleOnlyBtn');
  const triggerMetaOnlyBtn = document.getElementById('triggerMetaOnlyBtn');
  const abortPromptBtn = document.getElementById('abortPromptBtn');
  
  const googleBtn = document.getElementById('googleBtn');
  const fbLoginBtn = document.getElementById('fbLoginBtn');
  
  const statusBadge = document.getElementById('statusBadge');
  const eventLog = document.getElementById('eventLog');
  const clearLogsBtn = document.getElementById('clearLogsBtn');
  const jwtPayloadView = document.getElementById('jwtPayloadView');
  const themeToggle = document.getElementById('themeToggle');
  
  // Controls
  const includeGoogleToggle = document.getElementById('includeGoogleToggle');
  const includeMetaToggle = document.getElementById('includeMetaToggle');
  
  // Profile Card Elements
  const userProfileCard = document.getElementById('userProfileCard');
  const userPicture = document.getElementById('userPicture');
  const userName = document.getElementById('userName');
  const userEmail = document.getElementById('userEmail');
  const idpBadge = document.getElementById('idpBadge');
  const idpConfigUrl = document.getElementById('idpConfigUrl');
  const userSub = document.getElementById('userSub');
  const signOutBtn = document.getElementById('signOutBtn');

  let activeAbortController = null;
  let isGoogleReady = false;
  let isMetaReady = false;

  /**
   * Safe Logger Utility - Uses textContent to prevent XSS
   */
  function logEvent(tag, message) {
    const entry = document.createElement('div');
    entry.className = 'log-entry';

    const timeSpan = document.createElement('span');
    timeSpan.className = 'log-time';
    const now = new Date();
    timeSpan.textContent = now.toTimeString().split(' ')[0] + '.' + String(now.getMilliseconds()).padStart(3, '0');

    const tagSpan = document.createElement('span');
    let tagClass = 'tag-info';
    if (tag === 'FEDCM') tagClass = 'tag-fedcm';
    if (tag === 'SUCCESS') tagClass = 'tag-success';
    if (tag === 'WARN') tagClass = 'tag-warn';
    tagSpan.className = `log-tag ${tagClass}`;
    tagSpan.textContent = tag;

    const msgSpan = document.createElement('span');
    msgSpan.className = 'log-message';
    msgSpan.textContent = message;

    entry.appendChild(timeSpan);
    entry.appendChild(tagSpan);
    entry.appendChild(msgSpan);

    eventLog.appendChild(entry);
    eventLog.scrollTop = eventLog.scrollHeight;
  }

  /**
   * Base64URL JWT Decoder Helper
   */
  function parseJwt(token) {
    try {
      const base64Url = token.split('.')[1];
      if (!base64Url) return null;
      const base64 = base64Url.replace(/-/g, '+').replace(/_/g, '/');
      const jsonPayload = decodeURIComponent(
        atob(base64)
          .split('')
          .map(c => '%' + ('00' + c.charCodeAt(0).toString(16)).slice(-2))
          .join('')
      );
      return JSON.parse(jsonPayload);
    } catch (e) {
      logEvent('WARN', 'Failed to decode JWT: ' + e.message);
      return null;
    }
  }

  /**
   * Update Status Badge UI
   */
  function setStatus(text, type) {
    statusBadge.textContent = text;
    statusBadge.className = `status-badge status-${type}`;
  }

  /**
   * Handle Google Credential Response
   */
  function handleGoogleCredential(responseToken, configUrl) {
    logEvent('SUCCESS', 'Received Google Identity Credential');
    const payload = parseJwt(responseToken);
    
    if (payload) {
      logEvent('SUCCESS', `Google User: ${payload.name || payload.email} (${payload.sub})`);
      
      userPicture.setAttribute('src', payload.picture || 'https://via.placeholder.com/52?text=G');
      userName.textContent = payload.name || 'Google User';
      userEmail.textContent = payload.email || 'N/A';
      
      idpBadge.textContent = 'Google IdP';
      idpBadge.className = 'idp-badge idp-google';
      idpConfigUrl.textContent = configUrl || 'https://accounts.google.com/gsi/fedcm.json';
      userSub.textContent = payload.sub || 'N/A';
      
      userProfileCard.classList.remove('hidden');
      jwtPayloadView.textContent = JSON.stringify({ provider: 'Google', configURL: configUrl, payload }, null, 2);
      setStatus('Authenticated (Google)', 'active');
    } else {
      jwtPayloadView.textContent = responseToken;
    }
  }

  /**
   * Handle Meta / Facebook Credential Response
   */
  function handleMetaCredential(credentialObj, configUrl) {
    logEvent('SUCCESS', 'Received Meta (Facebook) Identity Credential');

    userPicture.setAttribute('src', 'https://via.placeholder.com/52/1877F2/FFFFFF?text=FB');
    userName.textContent = 'Facebook User';
    userEmail.textContent = 'Authenticated via Meta FedCM';
    
    idpBadge.textContent = 'Meta IdP';
    idpBadge.className = 'idp-badge idp-meta';
    idpConfigUrl.textContent = configUrl || 'https://www.facebook.com/fed_cm/config.json';
    userSub.textContent = credentialObj.id || 'Meta-User-ID';

    userProfileCard.classList.remove('hidden');
    jwtPayloadView.textContent = JSON.stringify({ provider: 'Meta (Facebook)', configURL: configUrl, credential: credentialObj }, null, 2);
    setStatus('Authenticated (Meta)', 'active');
  }

  /**
   * SINGLE FedCM API Call (`navigator.credentials.get`) with Multiple IdPs
   */
  async function triggerMultiIdpPrompt(filterIdp = 'all', mode = 'active') {
    if (!navigator.credentials || !navigator.credentials.get) {
      logEvent('WARN', 'Web Identity FedCM API (navigator.credentials.get) not supported in this browser.');
      return;
    }

    // Cancel any ongoing FedCM request
    if (activeAbortController) {
      logEvent('INFO', 'Cancelling previous active FedCM AbortController');
      activeAbortController.abort('New request initiated');
    }
    activeAbortController = new AbortController();

    const providers = [];

    // 1. Add Google IdP Config if enabled
    // Note: Google Identity Services SDK does not yet provide a getProviderConfig() helper method,
    // so the Google provider object is constructed manually.
    if ((filterIdp === 'all' || filterIdp === 'google') && includeGoogleToggle.checked) {
      providers.push({
        configURL: 'https://accounts.google.com/gsi/fedcm.json',
        clientId: DEFAULT_GOOGLE_CLIENT_ID
      });
    }

    // 2. Add Meta (Facebook) IdP Config if enabled
    // Meta JS SDK provides FB.FedCM.getProviderConfig() to dynamically retrieve Meta's provider config
    if ((filterIdp === 'all' || filterIdp === 'meta') && includeMetaToggle.checked) {
      let metaConfig;
      if (typeof FB !== 'undefined' && FB.FedCM && typeof FB.FedCM.getProviderConfig === 'function') {
        try {
          metaConfig = FB.FedCM.getProviderConfig({ clientId: DEFAULT_META_APP_ID });
          if (!metaConfig.clientId) {
            metaConfig.clientId = DEFAULT_META_APP_ID;
          }
          logEvent('INFO', 'Obtained Facebook FedCM config via FB.FedCM.getProviderConfig({ clientId: "fake_client_id" })');
        } catch (e) {
          logEvent('WARN', `FB.FedCM.getProviderConfig() error: ${e.message}. Using fallback.`);
          metaConfig = {
            configURL: 'https://www.facebook.com/fed_cm/config.json',
            clientId: DEFAULT_META_APP_ID
          };
        }
      } else {
        metaConfig = {
          configURL: 'https://www.facebook.com/fed_cm/config.json',
          clientId: DEFAULT_META_APP_ID
        };
      }
      providers.push(metaConfig);
    }

    if (providers.length === 0) {
      logEvent('WARN', 'No IdP providers selected in options. Please check Google or Meta toggles.');
      return;
    }

    logEvent('FEDCM', `Executing FedCM navigator.credentials.get() (mode: "${mode}") with ${providers.length} IdP config(s)...`);
    providers.forEach((p, idx) => {
      logEvent('FEDCM', `  [IdP ${idx + 1}] configURL: "${p.configURL}", clientId: "${p.clientId}"`);
    });

    try {
      setStatus(`FedCM ${mode} mode...`, 'pending');

      const credential = await navigator.credentials.get({
        identity: {
          providers: providers,
          mode: mode
        },
        signal: activeAbortController.signal
      });

      activeAbortController = null;

      if (!credential) {
        logEvent('WARN', 'FedCM call returned null or was cancelled');
        setStatus('Ready', 'active');
        return;
      }

      logEvent('SUCCESS', `FedCM Credential returned for provider config: ${credential.configURL}`);

      // Route response according to selected IdP configURL
      const usedConfigUrl = credential.configURL || '';
      if (usedConfigUrl.includes('google')) {
        handleGoogleCredential(credential.token || credential.credential, usedConfigUrl);
      } else if (usedConfigUrl.includes('facebook') || usedConfigUrl.includes('fed_cm') || usedConfigUrl.includes('meta')) {
        if (typeof FB !== 'undefined' && FB.FedCM && typeof FB.FedCM.processCredential === 'function') {
          FB.FedCM.processCredential(credential).then(res => {
            handleMetaCredential(res, usedConfigUrl);
          }).catch(err => {
            handleMetaCredential(credential, usedConfigUrl);
          });
        } else {
          handleMetaCredential(credential, usedConfigUrl);
        }
      } else {
        logEvent('INFO', 'Received token from provider: ' + usedConfigUrl);
        jwtPayloadView.textContent = JSON.stringify(credential, null, 2);
      }

    } catch (err) {
      if (err.name === 'AbortError') {
        logEvent('WARN', `FedCM Prompt Aborted: ${err.message}`);
        setStatus('Aborted', 'error');
      } else {
        logEvent('WARN', `FedCM Error (${mode} mode): ${err.name} - ${err.message}`);
        setStatus('Ready', 'active');
      }
      activeAbortController = null;
    }
  }

  /**
   * Initialize Google Identity Services SDK
   */
  function initGoogleSdk() {
    if (typeof google === 'undefined' || !google.accounts || !google.accounts.id) {
      setTimeout(initGoogleSdk, 400);
      return;
    }

    logEvent('INFO', 'Initializing Google Identity Services SDK...');
    try {
      google.accounts.id.initialize({
        client_id: DEFAULT_GOOGLE_CLIENT_ID,
        callback: (resp) => handleGoogleCredential(resp.credential, 'https://accounts.google.com/gsi/fedcm.json'),
        use_fedcm_for_prompt: true
      });

      isGoogleReady = true;
      logEvent('SUCCESS', 'Google SDK Initialized');
      checkOverallStatus();
    } catch (e) {
      logEvent('WARN', 'Google SDK Init failed: ' + e.message);
    }
  }

  /**
   * Initialize Meta (Facebook) SDK
   */
  function initMetaSdk() {
    window.fbAsyncInit = function () {
      logEvent('INFO', 'Initializing Meta (Facebook) JS SDK...');
      try {
        FB.init({
          appId: DEFAULT_META_APP_ID,
          cookie: true,
          xfbml: true,
          version: 'v22.0',
          fedCM: { autoPrompt: false }
        });

        isMetaReady = true;
        logEvent('SUCCESS', 'Meta JS SDK Initialized');
        checkOverallStatus();
      } catch (e) {
        logEvent('WARN', 'Meta SDK Init failed: ' + e.message);
      }
    };

    // If FB is already loaded
    if (typeof FB !== 'undefined') {
      window.fbAsyncInit();
    }
  }

  function checkOverallStatus() {
    if (isGoogleReady || isMetaReady) {
      setStatus('SDKs Ready', 'active');
    }
  }

  // --- Event Listeners ---

  // "Sign in with Google" Active Mode Button
  if (googleBtn) {
    googleBtn.addEventListener('click', () => {
      logEvent('INFO', 'User clicked "Sign in with Google" button -> Triggering Active Mode FedCM');
      triggerMultiIdpPrompt('google', 'active');
    });
  }

  // "Continue with Facebook" Active Mode Button
  if (fbLoginBtn) {
    fbLoginBtn.addEventListener('click', () => {
      logEvent('INFO', 'User clicked "Continue with Facebook" button -> Triggering Active Mode FedCM');
      triggerMultiIdpPrompt('meta', 'active');
    });
  }

  // Multi-IdP Prompt Trigger Button (Passive Mode)
  triggerMultiIdpPromptBtn.addEventListener('click', () => {
    triggerMultiIdpPrompt('all', 'passive');
  });

  // Single IdP Triggers (Passive Mode)
  triggerGoogleOnlyBtn.addEventListener('click', () => {
    triggerMultiIdpPrompt('google', 'passive');
  });

  triggerMetaOnlyBtn.addEventListener('click', () => {
    triggerMultiIdpPrompt('meta', 'passive');
  });

  // Abort Prompt Button
  if (abortPromptBtn) {
    abortPromptBtn.addEventListener('click', () => {
      if (activeAbortController) {
        logEvent('WARN', 'Aborting active FedCM prompt via AbortController signal...');
        activeAbortController.abort('User clicked Abort button');
        activeAbortController = null;
        setStatus('Aborted', 'error');
      } else {
        logEvent('INFO', 'No active FedCM request to abort');
      }
    });
  }

  // Clear Logs
  clearLogsBtn.addEventListener('click', () => {
    eventLog.replaceChildren();
    logEvent('INFO', 'Event log cleared');
  });

  // Sign Out / Reset
  signOutBtn.addEventListener('click', () => {
    if (typeof google !== 'undefined' && google.accounts && google.accounts.id) {
      google.accounts.id.disableAutoSelect();
    }
    userProfileCard.classList.add('hidden');
    jwtPayloadView.textContent = 'No credential received yet. Trigger Multi-IdP FedCM prompt to view identity credential.';
    logEvent('INFO', 'Signed out & reset local state');
    setStatus('Ready', 'active');
  });

  // Theme Toggle
  themeToggle.addEventListener('click', () => {
    const currentTheme = document.body.getAttribute('data-theme') || 'dark';
    const nextTheme = currentTheme === 'dark' ? 'light' : 'dark';
    document.body.setAttribute('data-theme', nextTheme);
    logEvent('INFO', `Switched theme to ${nextTheme} mode`);
    initGoogleSdk();
  });

  // Page Load
  window.addEventListener('load', () => {
    logEvent('INFO', 'Page loaded. Initializing SDKs...');
    initGoogleSdk();
    initMetaSdk();

    // Trigger Single FedCM Call on page load (passive mode for initial prompt)
    setTimeout(() => {
      triggerMultiIdpPrompt('all', 'passive');
    }, 1000);
  });

})();
