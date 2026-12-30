import React, {useEffect, useRef, useState} from "react";
import {
  Alert,
  Button,
  Card,
  CardBody,
  CardHeader,
  CardTitle,
  FormSelect,
  FormSelectOption,
  Gallery,
  GalleryItem,
  TextArea,
  TextInput,
} from "@patternfly/react-core";
import {
  changeRejected,
  isApplicationName,
  managedServicesDocument,
  removeManagedServicesApplication,
  replaceManagedServicesDocument,
  replaceManagedServicesJsonDocument,
  reviewManagedServicesDocument,
  setManagedServiceMode,
  updateManagedService,
  splitManagedServices,
} from "../api.js";
import {SchemaEditor} from "../schema-editor.jsx";
import {PresetDialog} from "../components/preset-dialog.jsx";
import {ServiceCard} from "../components/service-card.jsx";
import {SectionHeader} from "../components/section-header.jsx";
import {useConfirm} from "../hooks/use-confirm.jsx";
import {message} from "../lib/format.js";
import {managedServiceOperationsBusy, managedServiceRows} from "../view-model.js";

const REJECTED = "The change was refused and nothing was saved.";
const UNKNOWN =
  "The outcome of the save is unknown. Load the current revision before you save again.";

export function ServicesPage({data, active, mutate, busy}) {
  const services = managedServiceRows(data || {});
  const serviceBusy = managedServiceOperationsBusy(data || {}) || busy;
  const [document, setDocument] = useState(null);
  const [application, setApplication] = useState("");
  const [newApplication, setNewApplication] = useState("");
  const [formValue, setFormValue] = useState(null);
  const [yaml, setYaml] = useState("");
  const [editorMode, setEditorMode] = useState("form");
  const [dirty, setDirty] = useState(false);
  const [formValid, setFormValid] = useState(true);
  // A new number gives the form new fields, without the drafts of the old ones.
  const [formNumber, setFormNumber] = useState(0);
  // Text that is not part of the value yet is lost like any other edit.
  const hasEdits = dirty || (editorMode === "form" && !formValid);
  const [editorError, setEditorError] = useState("");
  const [saving, setSaving] = useState(false);
  const [loading, setLoading] = useState(false);
  const [needsReload, setNeedsReload] = useState(false);
  const [adding, setAdding] = useState(false);
  const {ask, dialog} = useConfirm(serviceBusy);
  const editorRequest = useRef(false);

  useEffect(() => {
    if (!hasEdits) return undefined;
    const warn = (event) => event.preventDefault();
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [hasEdits]);

  const file = document?.files.find((entry) => entry.application === application);

  const showApplication = (value, name) => {
    const shown = value.files.find((entry) => entry.application === name) || value.files[0];
    setApplication(shown.application);
    setFormValue(shown.document || null);
    setYaml(shown.yaml || "");
    if (!shown.document) setEditorMode("yaml");
    setNewApplication("");
    setEditorError("");
    setDirty(false);
    setFormNumber((current) => current + 1);
  };

  const discarding = (action) => {
    if (!hasEdits) return action();
    ask({
      title: "Discard unsaved edits?",
      text: `The edits in ${application}.yaml are not saved.`,
      action,
    });
  };

  const edit = (setter) => (value) => {
    setter(value);
    setDirty(true);
  };

  const addApplication = () => {
    const added = {
      application: newApplication,
      document: {schemaVersion: 3, services: {}},
      yaml: "schemaVersion: 3\nservices: {}\n",
      unsaved: true,
    };
    const next = {
      ...document,
      files: [...document.files.filter((entry) => !entry.unsaved), added],
    };
    setDocument(next);
    showApplication(next, added.application);
  };

  // Loads the current revision. Unsaved edits stay when keepEdits is set.
  const readDocument = async ({keepEdits = false} = {}) => {
    const value = await managedServicesDocument();
    if (value?.ok !== true || !/^[0-9a-f]{64}$/.test(value.revision)) {
      throw new Error("The server did not return a valid document revision.");
    }
    if (!Array.isArray(value.files) || value.files.length === 0) {
      throw new Error(value.error || "The server did not return the application files.");
    }
    const current = value.files.find((entry) => entry.application === application);
    if (keepEdits && hasEdits) {
      if (!current && file) value.files.push({...file, unsaved: true});
      setDocument(value);
      setEditorError(
        current?.yaml === file?.yaml
          ? ""
          : `${application}.yaml changed since you opened it. Saving replaces that change with your edits.`,
      );
    } else {
      setDocument(value);
      showApplication(value, application);
    }
    setNeedsReload(false);
  };

  const loadDocument = async () => {
    if (editorRequest.current) return;
    editorRequest.current = true;
    setLoading(true);
    try {
      if (!document) setEditorMode("form");
      await readDocument({keepEdits: true});
    } catch (reason) {
      setEditorError(message(reason));
    } finally {
      editorRequest.current = false;
      setLoading(false);
    }
  };

  const draft = () => [
    editorMode === "form" ? formValue : yaml,
    document.revision,
    document.split ? application : null,
  ];

  const saveDocument = () => {
    const replace =
      editorMode === "form" ? replaceManagedServicesJsonDocument : replaceManagedServicesDocument;
    return confirmed(() => replace(...draft()));
  };

  // The compiler names the access that the change adds. Without any, it saves.
  const reviewDocument = async () => {
    if (editorRequest.current || needsReload || serviceBusy || !formValid) return;
    editorRequest.current = true;
    setSaving(true);
    setEditorError("");
    let review;
    try {
      ({review} = await reviewManagedServicesDocument(...draft()));
      if (!Array.isArray(review)) throw new Error("The server did not return a review.");
    } catch (reason) {
      setEditorError(`${REJECTED} ${message(reason)}`);
      return;
    } finally {
      editorRequest.current = false;
      setSaving(false);
    }
    if (review.length === 0) {
      // The editor shows the failure.
      await saveDocument().catch(() => {});
      return;
    }
    ask({
      title: "Allow this access?",
      text: "This change opens an application or gives it more rights:",
      facts: review.map((fact) => `${fact.service}: ${fact.text}`),
      action: saveDocument,
    });
  };

  const removeApplication = () => {
    if (!file.unsaved) {
      return confirmed(() => removeManagedServicesApplication(document.revision, application));
    }
    const next = {...document, files: document.files.filter((entry) => entry !== file)};
    setDocument(next);
    showApplication(next, "");
  };

  // Saves and reports a failure in the editor.
  const submit = (operation) => confirmed(operation).catch(() => {});

  // The same for an action that a dialog asked for, which shows the failure too.
  const confirmed = async (operation) => {
    if (editorRequest.current || needsReload || serviceBusy) return;
    editorRequest.current = true;
    setSaving(true);
    setEditorError("");
    try {
      await mutate(async () => {
        const receipt = await operation();
        if (receipt?.ok !== true) throw new Error("The server did not confirm the save.");
        return receipt;
      });
      setNeedsReload(true);
      try {
        await readDocument();
      } catch (reason) {
        setEditorError(`Save confirmed. Unable to load the current revision. ${message(reason)}`);
      }
    } catch (reason) {
      const rejected = changeRejected(reason);
      setNeedsReload(!rejected);
      setEditorError(`${rejected ? REJECTED : UNKNOWN} ${message(reason)}`);
      throw reason;
    } finally {
      editorRequest.current = false;
      setSaving(false);
    }
  };

  return (
    <>
      <SectionHeader
        title="Managed Services V2"
        hint="/var/lib/nas-control/services is the sole mutable lifecycle authority. Each application has its own file."
        actionLabel="Edit services"
        onAction={loadDocument}
        actionDisabled={saving || loading || adding || document !== null}
      >
        <Button
          variant="secondary"
          onClick={() => setAdding(true)}
          isDisabled={!data?.protectedReady || loading || document !== null}
        >
          Add from a preset
        </Button>
      </SectionHeader>
      {adding ? (
        <PresetDialog
          installed={services.map((service) => service.id)}
          active={active}
          busy={serviceBusy}
          mutate={mutate}
          onClose={() => setAdding(false)}
        />
      ) : null}
      {dialog}
      {data?.managedServices?.error ? (
        <Alert variant="danger" isInline title="Some application settings cannot be read">
          {data.managedServices.error}
        </Alert>
      ) : null}
      {document ? (
        <p className="nas-muted">Close the editor to change modes or add a preset here.</p>
      ) : null}
      {!document && editorError ? <Alert variant="danger" isInline title={editorError} /> : null}
      <Gallery hasGutter>
        {services.map((service) => (
          <GalleryItem key={service.id}>
            <ServiceCard
              service={service}
              disabled={serviceBusy || document !== null}
              onUpdate={({major, changes, sources}) =>
                ask({
                  title: `Update ${service.label || service.id}?`,
                  text:
                    (major
                      ? "A new major version can need changes to the settings. Read its release notes first. "
                      : "") +
                    "Nobody can use the application until the new version works. It starts on a copy of the data. If it does not work, the present version returns with its own data.",
                  facts: [...changes, ...sources.map((source) => `Release notes: ${source}`)],
                  action: () => mutate(() => updateManagedService(service.id, major)),
                })
              }
              onMode={(serviceId, mode) => {
                const change = () => mutate(() => setManagedServiceMode(serviceId, mode));
                if (mode !== "off") {
                  // The shared mutation hook reports the error.
                  change().catch(() => {});
                  return;
                }
                ask({
                  title: `Turn off ${service.label || serviceId}?`,
                  text: "It stops now, and nobody can use it until you turn it on again. Its data stays.",
                  action: change,
                });
              }}
            />
          </GalleryItem>
        ))}
      </Gallery>
      {document ? (
        <Card className="nas-editor-card">
          <CardHeader>
            <CardTitle>Schema-driven desired state</CardTitle>
          </CardHeader>
          <CardBody>
            {/* An answer replaces the editor, so nothing is typed while one is under way. */}
            <fieldset className="nas-editor-fields" disabled={saving || loading}>
              <p className="nas-muted">
                The form below is generated from the same JSON Schema used by the V2 compiler. Raw
                YAML remains available for advanced edits.
              </p>
              {editorError ? (
                <Alert variant={needsReload ? "warning" : "danger"} isInline title={editorError} />
              ) : null}
              {file?.error ? (
                <Alert variant="danger" isInline title={`${application}.yaml cannot be read`}>
                  {file.error}
                </Alert>
              ) : null}
              {document.ignored?.length ? (
                <Alert
                  variant="warning"
                  isInline
                  title="Ignored files next to the application files"
                >
                  {document.ignored.join(", ")}
                </Alert>
              ) : null}
              {document.split ? (
                <div className="nas-actions nas-actions--wrap">
                  <FormSelect
                    aria-label="Application file"
                    value={application}
                    isDisabled={saving || needsReload}
                    onChange={(_event, value) => discarding(() => showApplication(document, value))}
                  >
                    {document.files.map((file) => (
                      <FormSelectOption
                        key={file.application}
                        value={file.application}
                        label={`${file.application}.yaml`}
                      />
                    ))}
                  </FormSelect>
                  <TextInput
                    aria-label="New application name"
                    placeholder="new-application"
                    value={newApplication}
                    onChange={(_event, value) => setNewApplication(value)}
                  />
                  <Button
                    variant="secondary"
                    onClick={() => discarding(addApplication)}
                    isDisabled={
                      saving ||
                      needsReload ||
                      !isApplicationName(newApplication) ||
                      document.files.some((file) => file.application === newApplication)
                    }
                  >
                    Add application
                  </Button>
                  <Button
                    variant="danger"
                    onClick={() =>
                      ask({
                        title: `Delete ${application}.yaml?`,
                        text: "Its services stop and disappear from the NAS. Their stored data stays, but the NAS forgets who may use it. To stop it for a while, turn it off instead.",
                        action: removeApplication,
                      })
                    }
                    isDisabled={saving || serviceBusy || needsReload || document.files.length === 1}
                  >
                    Delete application
                  </Button>
                </div>
              ) : (
                <div className="nas-actions nas-actions--wrap">
                  <Button
                    variant="secondary"
                    onClick={() => submit(() => splitManagedServices(document.revision))}
                    isDisabled={saving || serviceBusy || needsReload}
                  >
                    Give each application its own file
                  </Button>
                </div>
              )}
              <div className="nas-actions nas-actions--wrap">
                <Button
                  variant={editorMode === "form" ? "primary" : "secondary"}
                  onClick={() => setEditorMode("form")}
                  isDisabled={editorMode !== "form" && (hasEdits || !formValue)}
                >
                  Schema form
                </Button>
                <Button
                  variant={editorMode === "yaml" ? "primary" : "secondary"}
                  onClick={() => setEditorMode("yaml")}
                  isDisabled={editorMode !== "yaml" && hasEdits}
                >
                  Advanced YAML
                </Button>
                {hasEdits ? (
                  <span className="nas-muted">Save or discard to change the view.</span>
                ) : null}
              </div>
              {editorMode === "form" && formValue ? (
                <SchemaEditor
                  key={formNumber}
                  onValidity={setFormValid}
                  schema={document.schema}
                  value={formValue}
                  onChange={edit(setFormValue)}
                />
              ) : (
                <TextArea
                  value={yaml}
                  aria-label={`YAML of ${application}`}
                  onChange={(_event, value) => edit(setYaml)(value)}
                  rows={24}
                  resizeOrientation="vertical"
                />
              )}
              {formValid ? null : (
                <p className="nas-schema-error">Correct the marked fields before you save.</p>
              )}
              <div className="nas-actions nas-actions--wrap">
                <Button
                  onClick={reviewDocument}
                  isLoading={saving}
                  isDisabled={
                    saving ||
                    serviceBusy ||
                    needsReload ||
                    !formValid ||
                    (editorMode === "form" ? !formValue : !yaml)
                  }
                >
                  Validate, save, and reconcile
                </Button>
                {editorError ? (
                  <Button variant="secondary" onClick={loadDocument} isDisabled={saving}>
                    Load current revision
                  </Button>
                ) : null}
                {hasEdits ? (
                  <Button
                    variant="secondary"
                    onClick={() => discarding(() => showApplication(document, application))}
                    isDisabled={saving}
                  >
                    Discard edits
                  </Button>
                ) : null}
                <Button
                  variant="link"
                  onClick={() =>
                    discarding(() => {
                      setDocument(null);
                      setDirty(false);
                      setNeedsReload(false);
                    })
                  }
                  isDisabled={saving}
                >
                  Close
                </Button>
              </div>
            </fieldset>
          </CardBody>
        </Card>
      ) : null}
    </>
  );
}
