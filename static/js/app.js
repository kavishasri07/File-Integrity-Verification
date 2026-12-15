document.addEventListener('submit', (event) => {
  const message = event.target.dataset.confirm;
  if (message && !window.confirm(message)) event.preventDefault();
});

document.addEventListener('click', (event) => {
  const button = event.target.closest('[data-password-toggle]');
  if (!button) return;
  const field = button.closest('.password-field');
  const input = field && field.querySelector('input');
  if (!input) return;
  const show = input.type === 'password';
  input.type = show ? 'text' : 'password';
  field.classList.toggle('is-visible', show);
  button.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
  button.setAttribute('aria-pressed', String(show));
  button.title = show ? 'Hide password' : 'Show password';
});


document.addEventListener('submit', async (event) => {
  const form = event.target.closest('[data-local-hash-check]');
  if (!form) return;
  event.preventDefault();

  const status = form.querySelector('[data-hash-status]');
  const result = document.querySelector('[data-hash-result]');
  const file = form.querySelector('input[type=file]').files[0];
  const expected = form.querySelector('[name=expected_hash]').value.trim().toLowerCase();
  if (!file) return;
  result.hidden = true;
  status.classList.remove('error');
  if (expected && !/^[a-f0-9]{64}$/.test(expected)) {
    status.classList.add('error');
    status.textContent = 'The expected SHA-256 must contain exactly 64 hexadecimal characters.';
    return;
  }
  if (!window.crypto?.subtle) {
    status.classList.add('error');
    status.textContent = 'Secure browser hashing is unavailable. Open Integrix over HTTPS or use the local app.';
    return;
  }
  if (file.size > 100 * 1024 * 1024) {
    status.classList.add('error');
    status.textContent = 'This browser check supports files up to 100 MB. Use the local app for larger files.';
    return;
  }

  status.textContent = 'Calculating SHA-256 in your browser…';
  const submitButton = form.querySelector('button[type=submit]');
  form.setAttribute('aria-busy', 'true');
  submitButton.disabled = true;
  try {
    const bytes = await file.arrayBuffer();
    const hashBuffer = await window.crypto.subtle.digest('SHA-256', bytes);
    const digest = Array.from(new Uint8Array(hashBuffer), byte => byte.toString(16).padStart(2, '0')).join('');
    const comparison = expected ? (digest === expected ? 'MATCH' : 'MISMATCH') : '';
    result.hidden = false;
    result.querySelector('[data-hash-filename]').textContent = file.name;
    result.querySelector('[data-hash-size]').textContent = file.size.toLocaleString();
    result.querySelector('[data-hash-digest]').textContent = digest;
    const badge = result.querySelector('[data-hash-comparison]');
    badge.hidden = !comparison;
    badge.textContent = comparison;
    badge.classList.toggle('modified', comparison === 'MISMATCH');
    const expectedRow = result.querySelector('[data-hash-expected]');
    expectedRow.hidden = !expected;
    if (expected) expectedRow.querySelector('.hash').textContent = expected;
    status.textContent = 'Checked in your browser. The file contents were not uploaded.';
    result.focus({ preventScroll: true });
    result.scrollIntoView({
      behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth',
      block: 'center',
    });
  } catch (error) {
    status.classList.add('error');
    status.textContent = 'Could not calculate this file’s SHA-256. Try another file.';
  } finally {
    form.removeAttribute('aria-busy');
    submitButton.disabled = false;
  }
});
