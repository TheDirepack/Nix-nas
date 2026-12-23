const failure = (message, status) => Object.assign(new Error(message), { status });

export const fetchJson = async (input, init) => {
  // Only the sign-in page is ever a redirect target.
  const response = await fetch(input, { ...init, redirect: 'manual' });
  if (response.type === 'opaqueredirect') {
    throw failure(
      'Your sign-in expired. Sign in to the appliance again in another browser tab, then try again here; ' +
        'this page keeps what you entered.',
    );
  }
  let value;
  try {
    value = await response.json();
  } catch (_error) {
    throw failure(`Setup service returned an invalid response (${response.status}).`, response.status);
  }
  // The document of a failed job carries its reason in "error" too.
  if (!response.ok) {
    throw failure(value?.error || `Setup request failed (${response.status}).`, response.status);
  }
  return value;
};
