(function () {
  "use strict";

  const PASSKEY_BUTTON_LABEL = "使用通行密钥登录";

  let loginForm = null;
  let usernameInput = null;
  let submitButton = null;
  let alertBox = null;
  let busy = false;

  function showError(message) {
    if (!alertBox) {
      return;
    }
    alertBox.textContent = message;
    alertBox.hidden = false;
    alertBox.classList.add("is-visible");
  }

  function clearError() {
    if (!alertBox) {
      return;
    }
    alertBox.textContent = "";
    alertBox.hidden = true;
    alertBox.classList.remove("is-visible");
  }

  function setBusy(busyState) {
    if (!submitButton) {
      return;
    }
    submitButton.disabled = busyState;
    submitButton.textContent = busyState ? "正在验证..." : PASSKEY_BUTTON_LABEL;
  }

  function base64urlToBuffer(value) {
    const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
    const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
  }

  function bufferToBase64url(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = "";
    for (let i = 0; i < bytes.length; i += 1) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function csrfHeaders() {
    const headerInput = document.getElementById("pk-csrf-header");
    const tokenInput = document.getElementById("pk-csrf-token");
    let header = headerInput ? headerInput.value || "" : "";
    let token = tokenInput ? tokenInput.value || "" : "";
    if (!header || !token) {
      const headerMeta = document.querySelector('meta[name="csrf-header"]');
      const tokenMeta = document.querySelector('meta[name="csrf-token"]');
      header = headerMeta ? headerMeta.getAttribute("content") || "" : "";
      token = tokenMeta ? tokenMeta.getAttribute("content") || "" : "";
    }
    if (!header || !token) {
      const hidden = document.querySelector('input[name="_csrf"]');
      if (hidden && hidden.value) {
        header = "X-XSRF-TOKEN";
        token = hidden.value;
      }
    }
    if (!header || !token) {
      return {};
    }
    const headers = {};
    headers[header] = token;
    return headers;
  }

  async function postJson(url, body) {
    const response = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
        ...csrfHeaders()
      },
      body: JSON.stringify(body || {})
    });
    let data = null;
    try {
      data = await response.json();
    } catch (ignored) {
      data = null;
    }
    if (!response.ok) {
      if (response.status === 403) {
        throw new Error("页面会话已过期，请刷新登录页后重试。");
      }
      throw new Error((data && (data.message || data.error)) || "请求失败，请稍后重试");
    }
    return data;
  }

  async function loginWithPasskey() {
    if (busy) {
      return;
    }
    clearError();
    if (!window.PublicKeyCredential || !navigator.credentials) {
      showError("当前浏览器不支持通行密钥，请使用其他方式登录。");
      return;
    }
    busy = true;
    setBusy(true);
    try {
      const username = usernameInput ? usernameInput.value.trim() : "";
      const options = await postJson("/login/passkey/login/options", { username });

      options.challenge = base64urlToBuffer(options.challenge);
      if (Array.isArray(options.allowCredentials)) {
        options.allowCredentials = options.allowCredentials.map((item) => ({
          ...item,
          id: base64urlToBuffer(item.id)
        }));
      }

      const credential = await navigator.credentials.get({ publicKey: options });
      const payload = {
        id: credential.id,
        rawId: bufferToBase64url(credential.rawId),
        type: credential.type,
        response: {
          clientDataJSON: bufferToBase64url(credential.response.clientDataJSON),
          authenticatorData: bufferToBase64url(credential.response.authenticatorData),
          signature: bufferToBase64url(credential.response.signature),
          userHandle: credential.response.userHandle ? bufferToBase64url(credential.response.userHandle) : null
        },
        clientExtensionResults: credential.getClientExtensionResults ? credential.getClientExtensionResults() : {}
      };

      const result = await postJson("/login/passkey/login/verify", payload);
      window.location.href = (result && result.redirect) || "/uc";
    } catch (error) {
      if (error && (error.name === "NotAllowedError" || error.name === "AbortError")) {
        showError("已取消验证或验证超时，请重试。");
      } else if (error && error.name === "InvalidStateError") {
        showError("该通行密钥不可用，请尝试其他登录方式。");
      } else {
        showError((error && error.message) || "登录失败，请重试。");
      }
    } finally {
      busy = false;
      setBusy(false);
    }
  }

  function init() {
    loginForm = document.getElementById("login-form") || document.querySelector("form.halo-form");
    if (!loginForm) {
      return;
    }
    usernameInput = document.getElementById("username");
    alertBox = document.getElementById("passkey-alert");
    submitButton =
      loginForm.querySelector('button[type="submit"]') ||
      loginForm.querySelector('button:not([type="button"])');
    if (!submitButton) {
      return;
    }

    submitButton.textContent = PASSKEY_BUTTON_LABEL;

    loginForm.addEventListener(
      "submit",
      (event) => {
        event.preventDefault();
        event.stopImmediatePropagation();
        loginWithPasskey();
      },
      true
    );
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();