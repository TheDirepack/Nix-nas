// Answers that the setup command would refuse later. Keep the rules in sync
// with parseAdministrator in go/internal/setupconfig and the KeePass floor in
// go/internal/secret.

// inputrule.Line refuses C0 controls and DEL. It accepts the C1 controls.
const singleLine = (value) => !/[\x00-\x1f\x7f]/.test(value);

// Go counts characters, not UTF-16 units.
const longerThan = (value, limit) => [...value].length > limit;

// Go's white space is Unicode White_Space, which differs from trim() and \s.
const blank = (value) => !/\P{White_Space}/u.test(value);

// Authentik and the appliance own these names; see Reserved in
// go/internal/identityrule.
const RESERVED = /^(akadmin|nas-automation|root|ak-.*)$/;

const usernameError = (username) => {
  if (!username) return 'Enter a username.';
  if (RESERVED.test(username)) return 'This name is reserved. Choose another username.';
  return /^[a-z][a-z0-9_-]{0,31}$/.test(username) ? '' : 'Use a valid administrator username.';
};

const EMAIL = /^[^\p{White_Space}@]+@[^\p{White_Space}@]+\.[^\p{White_Space}@]+$/u;

const emailError = (email) => {
  if (!email) return 'Enter an email address.';
  const valid = singleLine(email) && !longerThan(email, 320) && EMAIL.test(email);
  return valid ? '' : 'Enter a valid administrator email address.';
};

const nameError = (name) =>
  !blank(name) && singleLine(name) && !longerThan(name, 256) ? '' : 'Enter a full name.';

// A resumed setup must take the password that it began with, so it has no floor
// of different characters.
const passwordError = (password, resumed) => {
  if ([...password].length < 12 || !singleLine(password)) {
    return 'Use an administrator password with at least 12 single-line characters.';
  }
  if (longerThan(password, 4096)) return 'The administrator password must not exceed 4096 characters.';
  if (!resumed && new Set(password).size < 6) {
    return 'Use at least 6 different characters in the administrator password.';
  }
  return password.includes(':') ? 'The administrator password must not contain a colon.' : '';
};

// Equality under Unicode simple case folding, as bytes.EqualFold decides it.
// toLowerCase() keeps apart for example "ς" and "σ". A browser with older
// Unicode tables than Go misses newer pairs, such as U+16EA0 and U+16EBB of
// Unicode 17; setup then refuses the pair and the wizard shows its message.
const equalFold = (left, right) =>
  new RegExp(`^${left.replace(/[\\^$.*+?()[\]{}|/]/g, '\\$&')}$`, 'iu').test(right);

const keePassError = (password, administratorPassword) => {
  if (!password) return 'Enter the KeePassXC database password.';
  if (!singleLine(password)) return 'KeePassXC database password must be a single line.';
  if ([...password].length < 16) return 'Use a KeePassXC database password with at least 16 characters.';
  if (longerThan(password, 4096)) return 'The KeePassXC database password must not exceed 4096 characters.';
  if (new Set(password).size < 6) {
    return 'Use at least 6 different characters in the KeePassXC database password.';
  }
  return equalFold(password, administratorPassword)
    ? 'The KeePassXC database password must differ from the administrator password.'
    : '';
};

export const accountErrors = (administrator, keePassPassword, keePassPasswordConfirm, { resumed = false } = {}) => {
  const { username, name, email, password, confirm } = administrator;
  return {
    username: usernameError(username),
    name: nameError(name),
    email: emailError(email),
    password: passwordError(password, resumed),
    confirm: password === confirm ? '' : 'The two administrator passwords differ.',
    keePass: keePassError(keePassPassword, password),
    keePassConfirm:
      keePassPassword === keePassPasswordConfirm ? '' : 'The two KeePassXC database passwords differ.',
  };
};

export const firstError = (errors) => Object.values(errors).find(Boolean) || '';
