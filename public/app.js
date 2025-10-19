// public/app.js
async function api(path, opts = {}) {
  const res = await fetch(path, opts);
  return res.json();
}

document.getElementById('btn-analyze').addEventListener('click', async () => {
  const input = document.getElementById('analyze-input').value;
  const r = await api('/api/analyze', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ input })
  });
  const el = document.getElementById('analyze-result');
  if (r.ok) {
    if (r.issues && r.issues.length) {
      el.innerHTML = `<strong style="color:#b33">Potential XSS patterns found:</strong> ${r.issues.join(', ')}`;
    } else {
      el.innerHTML = `<strong style="color:green">No suspicious patterns detected.</strong>`;
    }
  } else {
    el.textContent = 'Error analyzing input';
  }
});

const reflectInput = document.getElementById('reflect-input');
const linkVuln = document.getElementById('link-vuln');
const linkSafe = document.getElementById('link-safe');

function updateLinks() {
  const val = encodeURIComponent(reflectInput.value || '');
  linkVuln.href = `/reflect-vulnerable?input=${val}`;
  linkSafe.href = `/reflect-safe?input=${val}`;
}
reflectInput.addEventListener('input', updateLinks);
updateLinks();

document.getElementById('btn-store').addEventListener('click', async () => {
  const message = document.getElementById('store-input').value;
  await api('/api/store', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ message })
  });
  document.getElementById('store-input').value = '';
  loadMessages();
});

document.getElementById('btn-refresh').addEventListener('click', loadMessages);

async function loadMessages() {
  const r = await api('/api/messages');
  const container = document.getElementById('messages');
  container.innerHTML = '';
  if (!r.ok) return;
  r.messages.forEach(m => {
    const div = document.createElement('div');
    div.className = 'msg';
    div.innerHTML = `
      <div><strong>id:</strong> ${m.id} <small>${m.createdAt}</small></div>
      <div><strong>Detected patterns:</strong> ${m.issues.length ? m.issues.join(', ') : 'none'}</div>
      <div class="columns">
        <div>
          <h4>Vulnerable render (raw)</h4>
          <div class="box" id="raw-${m.id}">${m.raw}</div>
        </div>
        <div>
          <h4>Safe render (escaped)</h4>
          <div class="box" id="esc-${m.id}">${m.escaped}</div>
        </div>
      </div>
    `;
    container.appendChild(div);
  });
}

// initial load
loadMessages();
