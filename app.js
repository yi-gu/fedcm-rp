/**
 * Multi-IdP FedCM (Federated Credential Management) Relying Party Application
 * Single FedCM API Call with Google and Meta (Facebook) IdP Configurations
 */

(function () {
  'use strict';

  // Google OAuth client ID registered for this demo; the Meta (Facebook) App ID is still a placeholder
  const DEFAULT_GOOGLE_CLIENT_ID = '205557205137-p4t7508ugj8b98fj3o38f8s4d1srsunj.apps.googleusercontent.com';
  const DEFAULT_META_APP_ID = 'fake_client_id';
  // Sequential FedCM calls: delay between the Google call and the Meta (Facebook) call
  const SEQUENTIAL_CALLS_DELAY_MS = 5000;
  
  // DOM Elements
  const triggerMultiIdpPromptBtn = document.getElementById('triggerMultiIdpPromptBtn');
  const triggerGoogleOnlyBtn = document.getElementById('triggerGoogleOnlyBtn');
  const triggerMetaOnlyBtn = document.getElementById('triggerMetaOnlyBtn');
  const triggerSequentialCallsBtn = document.getElementById('triggerSequentialCallsBtn');
  const abortPromptBtn = document.getElementById('abortPromptBtn');
  
  const googleBtnContainer = document.getElementById('googleBtnContainer');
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

  // One `AbortController` per outstanding `navigator.credentials.get()` call made
  // by this page (not by the SDKs). The second of the sequential FedCM calls
  // doesn't abort the others, so there can be several.
  const activeAbortControllers = new Set();
  // Sequential FedCM calls: pending timer of the Meta (Facebook) call
  let sequentialCallsTimer = null;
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
   * Abort All Outstanding `navigator.credentials.get()` Calls Made by This Page
   */
  function abortActiveRequests(reason) {
    activeAbortControllers.forEach(controller => controller.abort(reason));
    activeAbortControllers.clear();
  }

  /**
   * Abort Outstanding `navigator.credentials.get()` Calls Before a New Request
   */
  function abortPreviousRequests() {
    if (activeAbortControllers.size > 0) {
      logEvent('INFO', 'Cancelling previous active FedCM AbortController');
      abortActiveRequests('New request initiated');
    }
  }

  /**
   * Cancel the Google One Tap Prompt, If It's Showing
   */
  function cancelGoogleOneTap() {
    if (isGoogleReady) {
      google.accounts.id.cancel();
    }
  }

  /**
   * SINGLE FedCM API Call (`navigator.credentials.get`) with Multiple IdPs
   */
  async function triggerMultiIdpPrompt(filterIdp = 'all', mode = 'active', abortPrevious = true) {
    if (!navigator.credentials || !navigator.credentials.get) {
      logEvent('WARN', 'Web Identity FedCM API (navigator.credentials.get) not supported in this browser.');
      return;
    }

    // Cancel any ongoing FedCM request, unless the caller keeps it outstanding
    // (the second of the sequential FedCM calls)
    if (abortPrevious) {
      abortPreviousRequests();
      cancelGoogleOneTap();
    }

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

    const abortController = new AbortController();
    activeAbortControllers.add(abortController);

    try {
      setStatus(`FedCM ${mode} mode...`, 'pending');

      const credential = await navigator.credentials.get({
        identity: {
          providers: providers,
          mode: mode
        },
        signal: abortController.signal
      });

      activeAbortControllers.delete(abortController);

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
      activeAbortControllers.delete(abortController);
    }
  }

  /**
   * Google One Tap via the GIS SDK (Passive Mode FedCM)
   */
  function promptGoogleOneTap() {
    if (!isGoogleReady) {
      logEvent('WARN', 'Google Identity Services SDK is not ready yet');
      return;
    }
    abortPreviousRequests();

    logEvent('FEDCM', 'Calling google.accounts.id.prompt() (Passive Mode FedCM via the GIS SDK)...');
    setStatus('Google One Tap...', 'pending');
    google.accounts.id.prompt((notification) => {
      // With FedCM, GIS doesn't report why the prompt was skipped.
      if (notification.isSkippedMoment()) {
        logEvent('WARN', 'Google One Tap skipped');
        setStatus('Ready', 'active');
      } else if (notification.isDismissedMoment()) {
        logEvent('INFO', `Google One Tap dismissed (reason: "${notification.getDismissedReason()}")`);
      }
    });
  }

  /**
   * Render the "Sign in with Google" Button via the GIS SDK (Active Mode FedCM)
   */
  function renderGoogleButton() {
    const options = {
      type: 'standard',
      theme: document.body.getAttribute('data-theme') === 'light' ? 'outline' : 'filled_black',
      size: 'large',
      text: 'signin_with',
      click_listener: () => {
        logEvent('INFO', 'User clicked "Sign in with Google" button -> GIS SDK triggers Active Mode FedCM');
        abortPreviousRequests();
      }
    };
    // Match the width of the Facebook button. GIS caps the button width at 400px.
    if (googleBtnContainer.clientWidth > 0) {
      options.width = Math.min(googleBtnContainer.clientWidth, 400);
    }
    googleBtnContainer.replaceChildren();
    google.accounts.id.renderButton(googleBtnContainer, options);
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
        callback: (resp) => {
          logEvent('INFO', `GIS SDK returned a credential (select_by: "${resp.select_by}")`);
          handleGoogleCredential(resp.credential, 'https://accounts.google.com/gsi/fedcm.json');
        },
        use_fedcm_for_prompt: true,
        use_fedcm_for_button: true
      });
      renderGoogleButton();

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

  // "Sign in with Google" Active Mode Button: rendered by the GIS SDK, see `renderGoogleButton()`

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

  // Sequential FedCM Calls Trigger Button (Passive Mode): Google first, then Meta (Facebook) after a delay
  triggerSequentialCallsBtn.addEventListener('click', () => {
    // Restart the sequence if the button is clicked again before the Meta call
    clearTimeout(sequentialCallsTimer);
    logEvent('INFO', `User clicked "Trigger sequential FedCM Calls" button -> Google One Tap now and Passive Mode FedCM with Meta (Facebook) in ${SEQUENTIAL_CALLS_DELAY_MS / 1000}s`);
    promptGoogleOneTap();
    sequentialCallsTimer = setTimeout(() => {
      sequentialCallsTimer = null;
      logEvent('INFO', 'Sequential FedCM calls -> Triggering Passive Mode FedCM with Meta (Facebook)');
      // Keep the Google One Tap prompt outstanding, so that both requests overlap
      triggerMultiIdpPrompt('meta', 'passive', /* abortPrevious= */ false);
    }, SEQUENTIAL_CALLS_DELAY_MS);
  });

  // Single IdP Triggers (Passive Mode)
  triggerGoogleOnlyBtn.addEventListener('click', () => {
    promptGoogleOneTap();
  });

  triggerMetaOnlyBtn.addEventListener('click', () => {
    triggerMultiIdpPrompt('meta', 'passive');
  });

  // Abort Prompt Button
  if (abortPromptBtn) {
    abortPromptBtn.addEventListener('click', () => {
      if (sequentialCallsTimer !== null) {
        clearTimeout(sequentialCallsTimer);
        sequentialCallsTimer = null;
        logEvent('WARN', 'Cancelled the pending Meta (Facebook) call of the sequential FedCM calls');
      }
      if (activeAbortControllers.size > 0) {
        logEvent('WARN', 'Aborting active FedCM prompt via AbortController signal...');
        abortActiveRequests('User clicked Abort button');
      } else {
        logEvent('INFO', 'No active navigator.credentials.get() request to abort');
      }
      // The One Tap prompt callback logs the dismissal, if the prompt was showing.
      cancelGoogleOneTap();
      setStatus('Aborted', 'error');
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
    // Match the "Sign in with Google" button to the new theme
    if (isGoogleReady) {
      renderGoogleButton();
    }
  });

  // Page Load
  window.addEventListener('load', () => {
    logEvent('INFO', 'Page loaded. Initializing SDKs...');
    initGoogleSdk();
    initMetaSdk();
  });

})();
