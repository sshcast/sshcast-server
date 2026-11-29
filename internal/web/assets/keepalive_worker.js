// Sshcast Background Keepalive Timer Worker
// Keeps heartbeat, reconnect, and alert timers unthrottled when the browser tab is backgrounded.
"use strict";

const intervals = new Map();
const timeouts = new Map();

function clearIntervalById(id) {
  const handle = intervals.get(id);
  if (handle !== undefined) {
    clearInterval(handle);
    intervals.delete(id);
  }
}

function clearTimeoutById(id) {
  const handle = timeouts.get(id);
  if (handle !== undefined) {
    clearTimeout(handle);
    timeouts.delete(id);
  }
}

self.onmessage = (ev) => {
  const msg = ev && ev.data ? ev.data : {};
  const id = typeof msg.id === "string" ? msg.id : "";
  switch (msg.op) {
    case "set_interval": {
      if (!id) return;
      clearIntervalById(id);
      const ms = Math.max(100, Number(msg.ms) || 1000);
      const handle = setInterval(() => {
        self.postMessage({ type: "tick", id, now: Date.now() });
      }, ms);
      intervals.set(id, handle);
      break;
    }
    case "clear_interval": {
      if (id) clearIntervalById(id);
      break;
    }
    case "set_timeout": {
      if (!id) return;
      clearTimeoutById(id);
      const ms = Math.max(0, Number(msg.ms) || 0);
      const handle = setTimeout(() => {
        timeouts.delete(id);
        self.postMessage({ type: "timeout", id, now: Date.now() });
      }, ms);
      timeouts.set(id, handle);
      break;
    }
    case "clear_timeout": {
      if (id) clearTimeoutById(id);
      break;
    }
    case "clear_all": {
      for (const handle of intervals.values()) clearInterval(handle);
      for (const handle of timeouts.values()) clearTimeout(handle);
      intervals.clear();
      timeouts.clear();
      break;
    }
  }
};
