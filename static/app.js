const form = document.getElementById('scanForm');
const escapeHTML = value => String(value).replace(/[&<>"']/g, ch => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
}[ch]));

form.addEventListener('submit', async event => {
  event.preventDefault();
  const button = document.getElementById('submit');
  const output = document.getElementById('result');
  button.disabled = true;
  button.textContent = 'در حال بررسی...';
  output.textContent = '';
  try {
    const response = await fetch('/scan', { method: 'POST', body: new FormData(form) });
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || 'خطا');
    let html = '<div class="resultbox">';
    html += '<h3 class="good">' + escapeHTML(data.domain) + '</h3>';
    html += '<div class="row"><b>وضعیت HTTP</b><span>' + escapeHTML(data.http_status) + '</span></div>';
    html += '<div class="row"><b>IPهای عمومی</b><span>' + escapeHTML(data.resolved_ips.join(', ')) + '</span></div>';
    html += '<div class="row"><b>TLS معتبر</b><span>' + (data.https_tls.valid ? 'بله' : 'بررسی ناموفق') + '</span></div>';
    html += '<div class="row"><b>انقضای گواهی</b><span>' + escapeHTML(data.https_tls.expires || 'نامشخص') + '</span></div>';
    html += '<h3>هدرهای امنیتی</h3>';
    for (const header of data.security_headers) {
      html += '<div class="row"><span>' + escapeHTML(header.name) + '</span>';
      html += '<b class="' + (header.present ? 'good' : 'bad') + '">' + (header.present ? 'وجود دارد' : 'وجود ندارد') + '</b></div>';
    }
    html += '<p class="muted">' + escapeHTML(data.note) + '</p></div>';
    output.innerHTML = html;
  } catch (error) {
    output.textContent = error.message;
    output.className = 'error';
  } finally {
    button.disabled = false;
    button.textContent = 'شروع اسکن امن';
  }
});
