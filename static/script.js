const passwordInput = document.getElementById("password");
const usernameInput = document.getElementById("username");
const toggleVisBtn = document.getElementById("toggle-vis");
const strengthLabel = document.getElementById("strength-label");
const scoreText = document.getElementById("score-text");
const meterFill = document.getElementById("meter-fill");
const entropyVal = document.getElementById("entropy-val");
const crackTime = document.getElementById("crack-time");
const reuseAlert = document.getElementById("reuse-alert");
const feedbackList = document.getElementById("feedback-list");
const suggestionsList = document.getElementById("suggestions-list");
const saveBtn = document.getElementById("save-btn");
const refreshGenBtn = document.getElementById("refresh-gen");
const saveStatus = document.getElementById("save-status");
const historyBody = document.getElementById("history-body");

function getBarColor(score) {
  if (score < 30) return "#dc2626";
  if (score < 50) return "#ea580c";
  if (score < 70) return "#ca8a04";
  if (score < 90) return "#16a34a";
  return "#059669";
}

function renderSuggestions(suggestions) {
  suggestionsList.innerHTML = "";
  suggestions.forEach((item) => {
    const row = document.createElement("div");
    row.className = "suggestion-item";

    const info = document.createElement("div");
    info.innerHTML = `<span class="suggestion-label">${item.label}</span><span class="suggestion-value"></span>`;
    info.querySelector(".suggestion-value").textContent = item.value;

    const btns = document.createElement("div");
    btns.className = "suggestion-btns";

    const useBtn = document.createElement("button");
    useBtn.type = "button";
    useBtn.className = "btn-secondary";
    useBtn.textContent = "Use";
    useBtn.addEventListener("click", () => {
      passwordInput.value = item.value;
      passwordInput.type = "text";
      toggleVisBtn.textContent = "Hide";
      runAnalysis();
    });

    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "btn-secondary";
    copyBtn.textContent = "Copy";
    copyBtn.addEventListener("click", async () => {
      await navigator.clipboard.writeText(item.value);
      copyBtn.textContent = "Copied";
      setTimeout(() => {
        copyBtn.textContent = "Copy";
      }, 1200);
    });

    btns.appendChild(useBtn);
    btns.appendChild(copyBtn);
    row.appendChild(info);
    row.appendChild(btns);
    suggestionsList.appendChild(row);
  });
}

async function runAnalysis() {
  const password = passwordInput.value;
  const username = usernameInput.value.trim() || "default";

  const res = await fetch("/api/analyze", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ password, username }),
  });
  const data = await res.json();

  strengthLabel.textContent = data.strength;
  scoreText.textContent = `Score: ${data.score} / 100`;
  meterFill.style.width = `${data.score}%`;
  meterFill.style.backgroundColor = password ? getBarColor(data.score) : "#9ca3af";

  entropyVal.textContent = `${data.entropy} bits`;
  crackTime.textContent = data.crack_time;

  if (data.reused) {
    reuseAlert.textContent = `Warning: This password was previously used for '${username}'. Please pick a new one.`;
    reuseAlert.classList.remove("hidden");
  } else {
    reuseAlert.classList.add("hidden");
  }

  document.querySelectorAll("#checklist li").forEach((li) => {
    const key = li.getAttribute("data-check");
    li.classList.toggle("passed", Boolean(data.checks[key]));
  });

  feedbackList.innerHTML = "";
  data.feedback.forEach((msg) => {
    const li = document.createElement("li");
    li.textContent = msg;
    feedbackList.appendChild(li);
  });

  if (data.suggestions && !suggestionsList.children.length) {
    renderSuggestions(data.suggestions);
  }
}

async function loadHistory() {
  const username = usernameInput.value.trim();
  const query = username ? `?username=${encodeURIComponent(username)}` : "";
  const res = await fetch(`/api/history${query}`);
  const data = await res.json();

  if (!data.history.length) {
    historyBody.innerHTML = '<tr><td colspan="4" class="muted">No passwords saved yet.</td></tr>';
    return;
  }

  historyBody.innerHTML = "";
  data.history.forEach((entry) => {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td></td>
      <td><code></code></td>
      <td><code></code></td>
      <td></td>
    `;
    const cells = tr.querySelectorAll("td");
    cells[0].textContent = entry.username;
    cells[1].querySelector("code").textContent = entry.salt_preview;
    cells[2].querySelector("code").textContent = entry.hash_preview;
    cells[3].textContent = entry.created_at;
    historyBody.appendChild(tr);
  });
}

toggleVisBtn.addEventListener("click", () => {
  const isHidden = passwordInput.type === "password";
  passwordInput.type = isHidden ? "text" : "password";
  toggleVisBtn.textContent = isHidden ? "Hide" : "Show";
});

passwordInput.addEventListener("input", () => {
  saveStatus.textContent = "";
  runAnalysis();
});

usernameInput.addEventListener("change", () => {
  runAnalysis();
  loadHistory();
});

refreshGenBtn.addEventListener("click", async () => {
  const res = await fetch("/api/generate");
  const data = await res.json();
  renderSuggestions(data.suggestions);
});

saveBtn.addEventListener("click", async () => {
  const password = passwordInput.value;
  const username = usernameInput.value.trim() || "default";

  const res = await fetch("/api/save", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ password, username }),
  });
  const data = await res.json();

  saveStatus.textContent = data.message;
  saveStatus.className = data.saved ? "status-msg status-ok" : "status-msg status-err";

  if (data.saved) {
    await runAnalysis();
    await loadHistory();
  }
});

runAnalysis();
loadHistory();
