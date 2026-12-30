import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from "react";
import {
  Button,
  Checkbox,
  FormSelect,
  FormSelectOption,
  Label,
  TextArea,
  TextInput,
} from "@patternfly/react-core";
import {
  defaultValue,
  migrateVariantValue,
  parseNumberText,
  propertyNamePattern,
  resolveSchema,
  schemaType,
  selectedSchema,
  selectVariantIndex,
  variantOptions,
  withProperty,
} from "./schema-model.js";

function hasOwn(value, key) {
  return value !== null && typeof value === "object" && Object.hasOwn(value, key);
}

function titleFor(schema, fallback) {
  return typeof schema.title === "string" && schema.title ? schema.title : fallback;
}

function description(schema) {
  return typeof schema.description === "string" && schema.description ? (
    <div className="nas-schema-description">{schema.description}</div>
  ) : null;
}

function replaceObjectKey(value, oldKey, newKey) {
  return Object.fromEntries(
    Object.entries(value).map(([key, entry]) => [key === oldKey ? newKey : key, entry]),
  );
}

// A field marks a draft that is not part of the value yet and cannot become part
// of it. The owner of the value must not save while one exists.
const InvalidDraft = createContext(() => undefined);

function useInvalidDraft(invalid) {
  const mark = useContext(InvalidDraft);
  useEffect(() => (invalid ? mark() : undefined), [invalid, mark]);
}

function NumberInput({id, label, schema, integer, value, onChange}) {
  // The text is kept while it is not a number, so a field can be cleared and retyped.
  const [draft, setDraft] = useState(null);
  const invalid = draft !== null && parseNumberText(draft, integer) === null;
  useInvalidDraft(invalid);
  // The message appears while typing: one that appears on blur would move the
  // buttons away under the pointer that is about to click one.
  return (
    <>
      <TextInput
        id={id}
        aria-label={label}
        aria-describedby={invalid ? `${id}-error` : undefined}
        validated={invalid ? "error" : "default"}
        type="number"
        value={draft ?? value ?? ""}
        min={schema.minimum}
        max={schema.maximum}
        step={integer ? 1 : "any"}
        // The browser reports text that it cannot read as "", which is not
        // always a change.
        onInput={(event) => {
          if (event.target.validity.badInput) setDraft("");
        }}
        onChange={(_event, next) => {
          setDraft(next);
          const parsed = parseNumberText(next, integer);
          if (parsed !== null) onChange(parsed);
        }}
        onBlur={() => {
          if (!invalid) setDraft(null);
        }}
      />
      {invalid ? (
        <span id={`${id}-error`} className="nas-schema-error" role="alert">
          Enter {integer ? "a whole number" : "a number"}, written without an exponent.
        </span>
      ) : null}
    </>
  );
}

function ScalarEditor({root, schema, value, onChange, id, label}) {
  const resolved = resolveSchema(root, schema);
  if (Object.hasOwn(resolved, "const")) return <code>{String(resolved.const)}</code>;
  if (Array.isArray(resolved.enum)) {
    return (
      <FormSelect
        id={id}
        aria-label={label}
        value={value === undefined ? "" : String(value)}
        onChange={(event) => {
          const option = resolved.enum.find((entry) => String(entry) === event.target.value);
          onChange(option);
        }}
      >
        {resolved.enum.includes(value) ? null : (
          <FormSelectOption
            value={value === undefined ? "" : String(value)}
            label={value === undefined ? "Not set" : `${value} (unknown value)`}
            isDisabled
          />
        )}
        {resolved.enum.map((entry) => (
          <FormSelectOption key={String(entry)} value={String(entry)} label={String(entry)} />
        ))}
      </FormSelect>
    );
  }

  const type = schemaType(root, resolved);
  if (type === "boolean") {
    return (
      <Checkbox
        id={id}
        aria-label={label}
        isChecked={value === true}
        onChange={(_event, checked) => onChange(checked)}
      />
    );
  }
  if (type === "integer" || type === "number") {
    return (
      <NumberInput
        id={id}
        label={label}
        schema={resolved}
        integer={type === "integer"}
        value={value}
        onChange={onChange}
      />
    );
  }
  const text = typeof value === "string" ? value : "";
  if ((resolved.maxLength || 0) > 256 || resolved.format === "textarea") {
    return (
      <TextArea
        id={id}
        aria-label={label}
        value={text}
        onChange={(_event, next) => onChange(next)}
        rows={4}
      />
    );
  }
  return (
    <TextInput
      id={id}
      aria-label={label}
      value={text}
      onChange={(_event, next) => onChange(next)}
      type="text"
      pattern={resolved.pattern}
    />
  );
}

function ArrayEditor({root, schema, value, onChange, path}) {
  const resolved = resolveSchema(root, schema);
  const items = Array.isArray(value) ? value : [];
  const itemSchema = resolved.items || {};
  // An item keeps the state of its fields when one before it is removed.
  const itemIds = useRef([]);
  const nextItemId = useRef(0);
  while (itemIds.current.length < items.length) itemIds.current.push(nextItemId.current++);
  itemIds.current.length = items.length;
  return (
    <div className="nas-schema-list">
      {items.map((entry, index) => (
        <div className="nas-schema-list-item" key={itemIds.current[index]}>
          <SchemaNode
            root={root}
            schema={itemSchema}
            value={entry}
            onChange={(next) => {
              const copy = [...items];
              copy[index] = next;
              onChange(copy);
            }}
            path={`${path}.${index}`}
            label={`Item ${index + 1}`}
            required
          />
          <Button
            variant="danger"
            size="sm"
            onClick={() => {
              itemIds.current.splice(index, 1);
              onChange(items.filter((_item, itemIndex) => itemIndex !== index));
            }}
          >
            Remove item
          </Button>
        </div>
      ))}
      <Button
        variant="secondary"
        size="sm"
        onClick={() => onChange([...items, defaultValue(root, itemSchema)])}
      >
        Add item
      </Button>
    </div>
  );
}

function keyProblem(key, names, pattern) {
  if (!key) return "A map key cannot be empty.";
  if (hasOwn(names, key)) return "That key already exists.";
  return pattern && !new RegExp(pattern).test(key) ? `Key must match ${pattern}.` : "";
}

function MapKeyInput({name, names, pattern, onRename}) {
  const [draft, setDraft] = useState(name);
  const [left, setLeft] = useState(false);
  const errorId = useId();
  const next = draft.trim();
  const problem = draft === name || next === name ? "" : keyProblem(next, names, pattern);
  const error = left ? problem : "";
  useInvalidDraft(Boolean(problem));
  const commit = () => {
    if (draft === name) return;
    setLeft(true);
    if (problem) return;
    setDraft(next);
    if (next !== name) onRename(next);
  };
  return (
    <>
      <TextInput
        value={draft}
        aria-label={`Key for ${name}`}
        aria-invalid={Boolean(error)}
        aria-describedby={error ? errorId : undefined}
        onChange={(_event, typed) => {
          setDraft(typed);
          setLeft(false);
        }}
        onBlur={commit}
        onKeyDown={(event) => {
          if (event.key === "Enter" && !event.nativeEvent.isComposing) {
            event.preventDefault();
            event.currentTarget.blur();
          }
        }}
      />
      {error ? (
        <span id={errorId} className="nas-schema-error" role="alert">
          {error}
        </span>
      ) : null}
    </>
  );
}

function ObjectEditor({root, schema, value, onChange, path}) {
  const resolved = resolveSchema(root, schema);
  const object = value && typeof value === "object" && !Array.isArray(value) ? value : {};
  const properties = resolved.properties || {};
  const required = new Set(resolved.required || []);
  const knownNames = new Set(Object.keys(properties));
  const dynamicSchema =
    resolved.additionalProperties && typeof resolved.additionalProperties === "object"
      ? resolved.additionalProperties
      : null;
  const dynamicEntries = Object.entries(object).filter(([name]) => !knownNames.has(name));
  const absentOptional = Object.keys(properties).filter(
    (name) => !required.has(name) && !hasOwn(object, name),
  );
  const [fieldToAdd, setFieldToAdd] = useState("");
  const [newKey, setNewKey] = useState("");
  const [keyError, setKeyError] = useState("");
  const entryIds = useRef(new Map());
  const nextEntryId = useRef(0);
  const entryKey = (name) => {
    if (!entryIds.current.has(name)) entryIds.current.set(name, nextEntryId.current++);
    return entryIds.current.get(name);
  };
  const namePattern = propertyNamePattern(root, resolved);

  const setProperty = (name, next) => onChange(withProperty(object, name, next));

  const addDynamic = () => {
    const key = newKey.trim();
    if (!key) return setKeyError("Enter a key.");
    if (hasOwn(object, key)) return setKeyError("That key already exists.");
    if (namePattern && !new RegExp(namePattern).test(key)) {
      return setKeyError(`Key must match ${namePattern}.`);
    }
    setProperty(key, defaultValue(root, dynamicSchema));
    setNewKey("");
    setKeyError("");
  };

  return (
    <div className="nas-schema-object">
      {Object.entries(properties).map(([name, childSchema]) => {
        const present = hasOwn(object, name);
        if (!present && !required.has(name)) return null;
        return (
          <div className="nas-schema-property" key={name}>
            <SchemaNode
              root={root}
              schema={childSchema}
              value={present ? object[name] : defaultValue(root, childSchema)}
              onChange={(next) => setProperty(name, next)}
              path={`${path}.${name}`}
              label={name}
              required={required.has(name)}
              missing={!present}
            />
            {!required.has(name) ? (
              <Button variant="link" size="sm" onClick={() => setProperty(name, undefined)}>
                Remove field
              </Button>
            ) : null}
          </div>
        );
      })}

      {absentOptional.length ? (
        <div className="nas-schema-add-row">
          <FormSelect
            id={`nas-schema-add-${path.replaceAll(/[^A-Za-z0-9_-]/g, "-")}`}
            aria-label={`Add optional field at ${path}`}
            value={fieldToAdd}
            onChange={(event) => setFieldToAdd(event.target.value)}
          >
            <FormSelectOption value="" label="Add optional field…" />
            {absentOptional.map((name) => (
              <FormSelectOption
                key={name}
                value={name}
                label={titleFor(resolveSchema(root, properties[name]), name)}
              />
            ))}
          </FormSelect>
          <Button
            variant="secondary"
            size="sm"
            isDisabled={!fieldToAdd}
            onClick={() => {
              if (!fieldToAdd) return;
              setProperty(fieldToAdd, defaultValue(root, properties[fieldToAdd]));
              setFieldToAdd("");
            }}
          >
            Add field
          </Button>
        </div>
      ) : null}

      {dynamicEntries.map(([name, entry]) => (
        <div className="nas-schema-map-entry" key={entryKey(name)}>
          <div className="nas-schema-map-key">
            <MapKeyInput
              name={name}
              names={object}
              pattern={namePattern}
              onRename={(next) => {
                entryIds.current.set(next, entryKey(name));
                entryIds.current.delete(name);
                onChange(replaceObjectKey(object, name, next));
              }}
            />
            <Button variant="danger" size="sm" onClick={() => setProperty(name, undefined)}>
              Remove
            </Button>
          </div>
          <SchemaNode
            root={root}
            schema={dynamicSchema}
            value={entry}
            onChange={(next) => setProperty(name, next)}
            path={`${path}.${name}`}
            label={name}
            keyLabel={name}
            required
          />
        </div>
      ))}

      {dynamicSchema ? (
        <div className="nas-schema-add-row">
          <TextInput
            value={newKey}
            aria-label={`New key at ${path}`}
            placeholder="New key"
            onChange={(_event, next) => {
              setNewKey(next);
              setKeyError("");
            }}
          />
          <Button variant="secondary" size="sm" onClick={addDynamic}>
            Add entry
          </Button>
          {keyError ? <span className="nas-schema-error">{keyError}</span> : null}
        </div>
      ) : null}
    </div>
  );
}

function SchemaNode({
  root,
  schema,
  value,
  onChange,
  path,
  label,
  required = false,
  missing = false,
  keyLabel = null,
}) {
  const resolved = resolveSchema(root, schema);
  const options = variantOptions(root, resolved);
  const selected = options.length ? selectVariantIndex(root, resolved, value) : -1;
  const active = options.length ? selectedSchema(root, resolved, value, selected) : resolved;
  const type = schemaType(root, active);
  const id = `nas-schema-${path.replaceAll(/[^A-Za-z0-9_-]/g, "-")}`;
  const title = titleFor(active, label);
  const legend = keyLabel ? (title === label ? keyLabel : `${keyLabel} — ${title}`) : title;

  return (
    <fieldset className={`nas-schema-node nas-schema-node--${type}`}>
      <legend>
        {legend} {required ? <Label isCompact>required</Label> : null}{" "}
        {missing ? (
          <Label isCompact color="orange">
            not set
          </Label>
        ) : null}
      </legend>
      {description(active)}
      {options.length ? (
        <label className="nas-schema-variant" htmlFor={`${id}-variant`}>
          <span>Shape</span>
          <FormSelect
            id={`${id}-variant`}
            value={selected}
            onChange={(event) => {
              const index = Number.parseInt(event.target.value, 10);
              onChange(migrateVariantValue(root, resolved, value, index));
            }}
          >
            {options.map((option) => (
              <FormSelectOption key={option.index} value={option.index} label={option.label} />
            ))}
          </FormSelect>
        </label>
      ) : null}
      {type === "object" ? (
        <ObjectEditor root={root} schema={active} value={value} onChange={onChange} path={path} />
      ) : type === "array" ? (
        <ArrayEditor root={root} schema={active} value={value} onChange={onChange} path={path} />
      ) : (
        <ScalarEditor
          root={root}
          schema={active}
          value={value}
          onChange={onChange}
          id={id}
          label={titleFor(active, label)}
        />
      )}
    </fieldset>
  );
}

// onValidity(false) says that a field holds text that the value does not have.
export function SchemaEditor({schema, value, onChange, onValidity}) {
  const root = useMemo(() => schema || {}, [schema]);
  const drafts = useRef(0);
  const report = useRef(onValidity);
  report.current = onValidity;
  const mark = useCallback(() => {
    if (drafts.current++ === 0) report.current?.(false);
    return () => {
      if (--drafts.current === 0) report.current?.(true);
    };
  }, []);
  if (!schema || typeof schema !== "object") {
    return <div>Managed Services V2 schema is unavailable.</div>;
  }
  return (
    <InvalidDraft.Provider value={mark}>
      <div className="nas-schema-editor">
        <SchemaNode
          root={root}
          schema={root}
          value={value}
          onChange={onChange}
          path="root"
          label="Desired state"
          required
        />
      </div>
    </InvalidDraft.Provider>
  );
}
