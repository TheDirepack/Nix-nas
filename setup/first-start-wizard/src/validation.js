// Answers that the setup command would refuse later. Keep the password rules in
// sync with go/internal/setupconfig.

const singleLine = (value) => !/\p{Cc}/u.test(value);

// Authentik and the appliance own these names; see Reserved in
// go/internal/identityrule.
const RESERVED = /^(akadmin|nas-automation|root|ak-.*)$/;

const usernameError = (username) => {
  if (!username) return 'Enter a username.';
  if (RESERVED.test(username)) return 'This name is reserved. Choose another username.';
  return /^[a-z_][a-z0-9_-]{0,31}$/.test(username) ? '' : 'Use a valid administrator username.';
};

const emailError = (email) => {
  if (!email) return 'Enter an email address.';
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ? '' : 'Enter a valid administrator email address.';
};

// A resumed setup must take the password that it began with, so it has no floor
// of different characters.
const passwordError = (password, resumed) => {
  if ([...password].length < 12 || !singleLine(password)) {
    return 'Use an administrator password with at least 12 single-line characters.';
  }
  if (!resumed && new Set(password).size < 6) {
    return 'Use at least 6 different characters in the administrator password.';
  }
  return password.includes(':') ? 'The administrator password must not contain a colon.' : '';
};

const keePassError = (password, administratorPassword) => {
  if (!password) return 'Enter the KeePassXC database password.';
  if (!singleLine(password)) return 'KeePassXC database password must be a single line.';
  if ([...password].length < 16) return 'Use a KeePassXC database password with at least 16 characters.';
  if (new Set(password).size < 6) {
    return 'Use at least 6 different characters in the KeePassXC database password.';
  }
  return password.toLowerCase() === administratorPassword.toLowerCase()
    ? 'The KeePassXC database password must differ from the administrator password.'
    : '';
};

export const accountErrors = (administrator, keePassPassword, keePassPasswordConfirm, { resumed = false } = {}) => {
  const { username, name, email, password, confirm } = administrator;
  return {
    username: usernameError(username),
    name: name.trim() && singleLine(name) ? '' : 'Enter a full name.',
    email: emailError(email),
    password: passwordError(password, resumed),
    confirm: password === confirm ? '' : 'The two administrator passwords differ.',
    keePass: keePassError(keePassPassword, password),
    keePassConfirm:
      keePassPassword === keePassPasswordConfirm ? '' : 'The two KeePassXC database passwords differ.',
  };
};

export const firstError = (errors) => Object.values(errors).find(Boolean) || '';
