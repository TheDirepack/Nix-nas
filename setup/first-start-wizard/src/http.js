// `refused` marks an answer after which nothing changed on the appliance. Any
// other failure leaves the outcome open.
const failure = (message, status, refused = false) => Object.assign(new Error(message), { status, refused });

export const fetchJson = async (input, init) => {
  // The browser sends the setup code by itself, and asks for it again after a restart
  // of the NAS, which has a new one.
  const response = await fetch(input, init);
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
