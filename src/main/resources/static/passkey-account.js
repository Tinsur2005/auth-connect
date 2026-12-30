(function () {
  "use strict";

  const addBtn = document.getElementById("passkey-add-btn");
  const nameInput = document.getElementById("passkey-name");
  const listBox = document.getElementById("passkey-list");
  const alertBox = document.getElementById("passkey-alert");

  let busy = false;

  function showError(message) {
    alertBox.textContent = message;
    alertBox.className = "pk-alert pk-alert-error is-visible";
  }

  function showSuccess(message) {
    alertBox.textContent = message;
    alertBox.className = "pk-alert pk-alert-success is-visible";
  }

  function clearAlert() {
    alertBox.textContent = "";
    alertBox.className = "pk-alert";
  }

  function setBusy(value) {
    busy = value;
    addBtn.disabled = value;
    addBtn.textContent = value ? "请稍候..." : "添加通行密钥";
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
    const headerMeta = document.querySelector('meta[name="csrf-header"]');
    const tokenMeta = document.querySelector('meta[name="csrf-token"]');
    const header = headerMeta ? headerMeta.getAttribute("content") : "";
    const token = tokenMeta ? tokenMeta.getAttribute("content") : "";
    if (!header || !token) {
      return {};
    }
    const headers = {};
    headers[header] = token;
    return headers;
  }

  async function requestJson(url, options) {
    const response = await fetch(url, {
      ...options,
      credentials: "same-origin",
      headers: {
        "Accept": "application/json",
        "Content-Type": "application/json",
        ...(options && options.headers ? options.headers : {}),
        ...csrfHeaders()
      }
    });
    let data = null;
    try {
      data = await response.json();
    } catch (ignored) {
      data = null;
    }
    if (response.status === 401) {
      window.location.href = "/login?redirect_uri=" + encodeURIComponent("/login/passkey/account");
      throw new Error("请先登录");
    }
    if (!response.ok) {
      throw new Error((data && (data.message || data.error)) || "请求失败，请稍后重试");
    }
    return data;
  }

  function formatTime(value) {
    if (!value) {
      return "";
    }
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) {
      return "";
    }
    return date.toLocaleString("zh-CN", {
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit"
    });
  }

  function renderList(items) {
    listBox.innerHTML = "";
    if (!items || items.length === 0) {
      const empty = document.createElement("div");
      empty.className = "pk-empty";
      empty.textContent = "还没有添加通行密钥。点击上方按钮，为当前账号添加第一个通行密钥。";
      listBox.appendChild(empty);
      return;
    }
    items.forEach((item) => {
      const row = document.createElement("div");
      row.className = "pk-item";

      const main = document.createElement("div");
      main.className = "pk-item-main";
      const name = document.createElement("div");
      name.className = "pk-item-name";
      name.textContent = item.name || "未命名通行密钥";
      main.appendChild(name);
      const meta = document.createElement("div");
      meta.className = "pk-item-meta";
      const parts = [];
      if (item.createdAt) {
        parts.push("创建于 " + formatTime(item.createdAt));
      }
      if (item.lastUsedAt) {
        parts.push("最近使用 " + formatTime(item.lastUsedAt));
      }
      meta.textContent = parts.length > 0 ? parts.join(" · ") : "暂无使用记录";
      main.appendChild(meta);

      const actions = document.createElement("div");
      actions.className = "pk-item-actions";
      const renameBtn = document.createElement("button");
      renameBtn.type = "button";
      renameBtn.className = "pk-btn pk-btn-ghost pk-btn-sm";
      renameBtn.textContent = "重命名";
      renameBtn.addEventListener("click", () => renameItem(item));
      const deleteBtn = document.createElement("button");
      deleteBtn.type = "button";
      deleteBtn.className = "pk-btn pk-btn-danger pk-btn-sm";
      deleteBtn.textContent = "删除";
      deleteBtn.addEventListener("click", () => deleteItem(item));
      actions.appendChild(renameBtn);
      actions.appendChild(deleteBtn);

      row.appendChild(main);
      row.appendChild(actions);
      listBox.appendChild(row);
    });
  }

  async function loadList() {
    try {
      const data = await requestJson("/login/passkey/credentials", { method: "GET" });
      renderList(data && data.credentials);
    } catch (error) {
      showError((error && error.message) || "加载通行密钥失败");
    }
  }

  async function addPasskey() {
    if (busy) {
      return;
    }
    clearAlert();
    if (!window.PublicKeyCredential || !navigator.credentials) {
      showError("当前浏览器不支持通行密钥。");
      return;
    }
    setBusy(true);
    try {
      const name = nameInput.value.trim();
      const options = await requestJson("/login/passkey/register/options", {
        method: "POST",
        body: JSON.stringify({ name })
      });
      options.challenge = base64urlToBuffer(options.challenge);
      options.user.id = base64urlToBuffer(options.user.id);
      if (Array.isArray(options.excludeCredentials)) {
        options.excludeCredentials = options.excludeCredentials.map((item) => ({
          ...item,
          id: base64urlToBuffer(item.id)
        }));
      }

      const credential = await navigator.credentials.create({ publicKey: options });
      const transports = credential.response.getTransports ? credential.response.getTransports() : [];
      const payload = {
        id: credential.id,
        rawId: bufferToBase64url(credential.rawId),
        type: credential.type,
        response: {
          clientDataJSON: bufferToBase64url(credential.response.clientDataJSON),
          attestationObject: bufferToBase64url(credential.response.attestationObject),
          transports: transports
        },
        clientExtensionResults: credential.getClientExtensionResults
          ? credential.getClientExtensionResults()
          : {}
      };

      await requestJson("/login/passkey/register/verify", {
        method: "POST",
        body: JSON.stringify(payload)
      });
      nameInput.value = "";
      showSuccess("通行密钥添加成功。");
      await loadList();
    } catch (error) {
      if (error && (error.name === "NotAllowedError" || error.name === "AbortError")) {
        showError("已取消创建或操作超时。");
      } else if (error && error.name === "InvalidStateError") {
        showError("该设备已经为此账号添加过通行密钥。");
      } else {
        showError((error && error.message) || "添加通行密钥失败");
      }
    } finally {
      setBusy(false);
    }
  }

  async function renameItem(item) {
    clearAlert();
    const nextName = window.prompt("请输入新的通行密钥名称", item.name || "我的通行密钥");
    if (nextName === null) {
      return;
    }
    const name = nextName.trim();
    if (!name) {
      showError("名称不能为空");
      return;
    }
    try {
      await requestJson("/login/passkey/credentials/rename", {
        method: "POST",
        body: JSON.stringify({ id: item.id, name })
      });
      showSuccess("已重命名。");
      await loadList();
    } catch (error) {
      showError((error && error.message) || "重命名失败");
    }
  }

  async function deleteItem(item) {
    clearAlert();
    if (!window.confirm("确定删除通行密钥「" + (item.name || "未命名通行密钥") + "」吗？删除后该设备将无法用于登录。")) {
      return;
    }
    try {
      await requestJson("/login/passkey/credentials/delete", {
        method: "POST",
        body: JSON.stringify({ id: item.id })
      });
      showSuccess("已删除通行密钥。");
      await loadList();
    } catch (error) {
      showError((error && error.message) || "删除失败");
    }
  }

  addBtn.addEventListener("click", addPasskey);
  nameInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      event.preventDefault();
      addPasskey();
    }
  });

  loadList();
})();