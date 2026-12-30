import React from 'react';
import { FormGroup, TextInput, HelperText, HelperTextItem } from '@patternfly/react-core';

// An empty field is not reported: the operator may not have reached it yet.
const FieldError = ({ value, error }) =>
  value && error ? (
    <HelperText>
      <HelperTextItem variant="error">{error}</HelperTextItem>
    </HelperText>
  ) : null;

const AdminStep = ({
  errors,
  administrator,
  onAdministrator,
  keePassPassword,
  onKeePassPassword,
  keePassPasswordConfirm,
  onKeePassPasswordConfirm,
}) => {
  const update = (field) => (_event, value) => onAdministrator({ ...administrator, [field]: value });

  return (
    <div className="nas-wizard-step">
      <p className="nas-wizard-intro">
        This account becomes the first NAS administrator in Authentik and on the local recovery
        plane. Choose a username different from your recovery administrator and other local accounts.
        Use a strong password that you can store safely.
      </p>
      <FormGroup label="Username" fieldId="wizard-admin-username" isRequired>
        <TextInput
          id="wizard-admin-username"
          value={administrator.username}
          onChange={update('username')}
          autoComplete="username"
          maxLength={32}
          pattern="[a-z_][a-z0-9_-]{0,31}"
        />
        <HelperText>
          <HelperTextItem>Use lowercase letters, numbers, underscores, or hyphens. This name is used for sign-in.</HelperTextItem>
        </HelperText>
        <FieldError value={administrator.username} error={errors.username} />
      </FormGroup>
      <FormGroup label="Full name" fieldId="wizard-admin-name" isRequired>
        <TextInput
          id="wizard-admin-name"
          value={administrator.name}
          onChange={update('name')}
          autoComplete="name"
          maxLength={256}
        />
        <HelperText>
          <HelperTextItem>Shown in Authentik and in operator-facing audit messages.</HelperTextItem>
        </HelperText>
        <FieldError value={administrator.name} error={errors.name} />
      </FormGroup>
      <FormGroup label="Email" fieldId="wizard-admin-email" isRequired>
        <TextInput
          id="wizard-admin-email"
          type="email"
          value={administrator.email}
          onChange={update('email')}
          autoComplete="email"
          maxLength={320}
        />
        <HelperText>
          <HelperTextItem>Used for account recovery and notifications; it is not displayed publicly.</HelperTextItem>
        </HelperText>
        <FieldError value={administrator.email} error={errors.email} />
      </FormGroup>
      <FormGroup label="Password" fieldId="wizard-admin-password" isRequired>
        <TextInput
          id="wizard-admin-password"
          type="password"
          value={administrator.password}
          onChange={update('password')}
          autoComplete="new-password"
          minLength={12}
        />
        <HelperText>
          <HelperTextItem>Use at least 12 characters, at least 6 of them different, without a colon, and avoid reusing a password from another service.</HelperTextItem>
        </HelperText>
        <FieldError value={administrator.password} error={errors.password} />
      </FormGroup>
      <FormGroup label="Confirm password" fieldId="wizard-admin-password-confirm" isRequired>
        <TextInput
          id="wizard-admin-password-confirm"
          type="password"
          value={administrator.confirm}
          onChange={update('confirm')}
          autoComplete="new-password"
          minLength={12}
        />
        <FieldError value={administrator.confirm} error={errors.confirm} />
      </FormGroup>
      <HelperText>
        <HelperTextItem>The KeePassXC password only unlocks the boot-side appliance secret database. It is not an account password.</HelperTextItem>
        <HelperTextItem>It is the only protection for the storage encryption key, so use at least 16 characters (a passphrase of several words works well) and do not reuse the administrator password.</HelperTextItem>
      </HelperText>
      <FormGroup label="KeePassXC database password" fieldId="wizard-keepass-password" isRequired>
        <TextInput
          id="wizard-keepass-password"
          type="password"
          value={keePassPassword}
          onChange={(_event, value) => onKeePassPassword(value)}
          autoComplete="new-password"
          minLength={16}
        />
        <FieldError value={keePassPassword} error={errors.keePass} />
      </FormGroup>
      <FormGroup
        label="Confirm KeePassXC database password"
        fieldId="wizard-keepass-password-confirm"
        isRequired
      >
        <TextInput
          id="wizard-keepass-password-confirm"
          type="password"
          value={keePassPasswordConfirm}
          onChange={(_event, value) => onKeePassPasswordConfirm(value)}
          autoComplete="new-password"
          minLength={16}
        />
        <FieldError value={keePassPasswordConfirm} error={errors.keePassConfirm} />
      </FormGroup>
    </div>
  );
};

export default AdminStep;
