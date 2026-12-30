import React, {useEffect, useState} from "react";
import {
  Alert,
  Button,
  Modal,
  ModalBody,
  ModalFooter,
  ModalHeader,
  ModalVariant,
  Spinner,
  TextInput,
  Title,
} from "@patternfly/react-core";
import {changeRejected, installPreset, listPresets, reviewPreset} from "../api.js";
import {message} from "../lib/format.js";
import {matchingPresets, presetFromLink} from "../presets-model.js";
import {safeApplicationUrl} from "../view-model.js";

const MAX_FILE = 1 << 20;

function Facts({title, items}) {
  return items.length === 0 ? null : (
    <>
      <Title headingLevel="h3" size="md">
        {title}
      </Title>
      <ul>
        {items.map((item) => (
          <li key={item} className="nas-break">
            {item}
          </li>
        ))}
      </ul>
    </>
  );
}

function PresetReview({review}) {
  return (
    <>
      <p>{review.description}</p>
      <Facts title="It asks for" items={review.access} />
      <Facts title="Its address" items={[review.address]} />
      <Facts title="It stores data in" items={review.storage} />
      <Facts title="It downloads" items={review.images} />
    </>
  );
}

// installed holds the names of the applications that the NAS has already. active
// says that the page of the dialog is shown.
export function PresetDialog({installed, active, busy, mutate, onClose}) {
  const [presets, setPresets] = useState(null);
  const [listError, setListError] = useState("");
  const [search, setSearch] = useState("");
  const [link, setLink] = useState("");
  // The preset that the review and the installation work on.
  const [chosen, setChosen] = useState(null);
  const [review, setReview] = useState(null);
  const [done, setDone] = useState(false);
  // The administrator that the installation created in the application.
  const [account, setAccount] = useState(null);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState("");
  const [unknown, setUnknown] = useState(false);

  useEffect(() => {
    let open = true;
    listPresets().then(
      (list) => open && setPresets(list.presets),
      (reason) => open && setListError(message(reason)),
    );
    return () => {
      open = false;
    };
  }, []);

  // The dialog is drawn outside its page, so it leaves with the page. One that
  // holds an installation or its result is only hidden until the page returns.
  const idle = !running && !done && !unknown;
  useEffect(() => {
    if (!active && idle) onClose();
  }, [active, idle, onClose]);

  // What follows from the outcome is set before the dialog counts as idle again.
  const run = async (operation, failed) => {
    setRunning(true);
    setError("");
    try {
      await operation();
    } catch (reason) {
      setError(message(reason));
      failed?.(reason);
    } finally {
      setRunning(false);
    }
  };

  const look = (read) =>
    run(async () => {
      const preset = await read();
      setReview(await reviewPreset(preset));
      setChosen(preset);
    });

  const importFile = (event) => {
    const file = event.target.files[0];
    event.target.value = "";
    if (!file) return;
    look(async () => {
      if (file.size > MAX_FILE) throw new Error("The file is larger than 1 MiB.");
      return {text: await file.text()};
    });
  };

  const install = () =>
    run(
      async () => {
        await mutate(
          async () => {
            const result = await installPreset(chosen, review.digest);
            setAccount(result.administrator || null);
            return result;
          },
          {notice: `${review.name} is installed.`},
        );
        setDone(true);
      },
      (reason) => setUnknown(!changeRejected(reason)),
    );

  const title = review
    ? done
      ? `${review.name} is installed`
      : `Install ${review.name}?`
    : "Add from a preset";
  const shown = matchingPresets(presets || [], search);
  const address = done ? safeApplicationUrl(review.address) : null;
  return (
    <Modal
      isOpen={active}
      variant={ModalVariant.medium}
      aria-label={title}
      onClose={running ? undefined : onClose}
    >
      <ModalHeader title={title} />
      <ModalBody>
        {error ? (
          <Alert
            variant={unknown ? "warning" : "danger"}
            isInline
            title={unknown ? "It is unknown whether this took effect" : error}
          >
            {unknown ? `Check the applications before you try again. ${error}` : null}
          </Alert>
        ) : null}
        {!review ? (
          <>
            <TextInput
              type="search"
              aria-label="Search the presets"
              placeholder="Search"
              value={search}
              onChange={(_event, value) => setSearch(value)}
            />
            {listError ? <Alert variant="warning" isInline title={listError} /> : null}
            {!presets && !listError ? <Spinner size="md" aria-label="Loading the presets" /> : null}
            {presets && shown.length === 0 ? (
              <p className="nas-muted">There is no such preset.</p>
            ) : null}
            <ul className="nas-presets">
              {shown.map((preset) => (
                <li key={preset.id}>
                  <span>
                    <strong>{preset.name}</strong>{" "}
                    <span className="nas-muted">{preset.category}</span>
                    <br />
                    {preset.description}
                  </span>
                  <Button
                    variant="secondary"
                    aria-label={`Look at ${preset.name}`}
                    onClick={() => look(async () => ({source: preset.id}))}
                    isDisabled={running || installed.includes(preset.id)}
                  >
                    {installed.includes(preset.id) ? "Installed" : "Look at it"}
                  </Button>
                </li>
              ))}
            </ul>
            <Title headingLevel="h3" size="md">
              Import another preset
            </Title>
            <p className="nas-muted">
              Nobody checked a preset from another place. You see what it asks for before anything
              changes.
            </p>
            <div className="nas-actions nas-actions--wrap">
              <TextInput
                aria-label="Link to a preset"
                placeholder="https://"
                value={link}
                onChange={(_event, value) => setLink(value)}
              />
              <Button
                variant="secondary"
                onClick={() => look(async () => presetFromLink(link))}
                isDisabled={running || link.trim() === ""}
              >
                Open link
              </Button>
            </div>
            <label className="nas-file">
              Or choose a file:{" "}
              <input type="file" accept=".yaml,.yml" onChange={importFile} disabled={running} />
            </label>
          </>
        ) : null}
        {review && !done ? <PresetReview review={review} /> : null}
        {review && !done && running ? (
          <p role="status">The first start downloads the images. This can take several minutes.</p>
        ) : null}
        {done ? (
          <>
            <p className="nas-break">
              {address ? (
                <a href={address} target="_blank" rel="noopener noreferrer">
                  {review.address}
                </a>
              ) : (
                review.address
              )}
            </p>
            {account ? (
              <p>
                The NAS created the administrator of this application. Sign in as{" "}
                <strong className="nas-break">{account.user}</strong> with the password{" "}
                <code className="nas-break">{account.password}</code>. To see it again, run{" "}
                <code>sudo nas-preset administrator {review.id}</code> on the NAS.
              </p>
            ) : null}
            <p className="nas-after">{review.after}</p>
          </>
        ) : null}
      </ModalBody>
      <ModalFooter>
        {review && !done && !unknown ? (
          <Button onClick={install} isLoading={running} isDisabled={running || busy}>
            Install
          </Button>
        ) : null}
        {review && !done && !unknown ? (
          <Button
            variant="secondary"
            onClick={() => {
              setReview(null);
              setError("");
            }}
            isDisabled={running}
          >
            Back
          </Button>
        ) : null}
        <Button variant="link" onClick={onClose} isDisabled={running}>
          {done || unknown ? "Close" : "Cancel"}
        </Button>
      </ModalFooter>
    </Modal>
  );
}
