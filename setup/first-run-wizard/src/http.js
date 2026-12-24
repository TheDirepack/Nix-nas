// `refused` marks an answer after which nothing changed on the appliance. Any
// other failure leaves the outcome open.
const failure = (message, status, refused = false) => Object.assign(new Error(message), { status, refused });

export const fetchJson = async (input, init) => {
  // Only the sign-in page is ever a redirect target.
  const response = await fetch(input, { ...init, redirect: 'manual' });
  if (response.type === 'opaqueredirect') {
    throw failure(
      'Your sign-in expired. Sign in to the appliance again in another browser tab, then try again here; ' +
        'this page keeps what you entered.',
      undefined,
      true,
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
    throw failure(
      value?.error || `Setup request failed (${response.status}).`,
      response.status,
      response.status >= 400 && response.status < 500,
    );
  }
  return value;
};
