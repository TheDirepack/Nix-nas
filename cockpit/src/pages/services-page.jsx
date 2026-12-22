import React, {useRef, useState} from "react";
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
  isApplicationName,
  managedServicesDocument,
  replaceManagedServicesDocument,
  replaceManagedServicesJsonDocument,
  setManagedServiceMode,
  splitManagedServices,
} from "../api.js";
import {SchemaEditor} from "../schema-editor.jsx";
import {ServiceCard} from "../components/service-card.jsx";
import {SectionHeader} from "../components/section-header.jsx";
import {message} from "../lib/format.js";
import {managedServiceOperationsBusy, managedServiceRows} from "../view-model.js";

export function ServicesPage({data, mutate, busy}) {
  const services = managedServiceRows(data || {});
  const serviceBusy = managedServiceOperationsBusy(data || {}) || busy;
  const [document, setDocument] = useState(null);
  const [application, setApplication] = useState("");
  const [newApplication, setNewApplication] = useState("");
  const [formValue, setFormValue] = useState(null);
  const [yaml, setYaml] = useState("");
  const [editorMode, setEditorMode] = useState("form");
  const [editorError, setEditorError] = useState("");
  const [saving, setSaving] = useState(false);
  const [needsReload, setNeedsReload] = useState(false);
  const editorRequest = useRef(false);

  const showApplication = (value, name) => {
    const file = value.files.find((entry) => entry.application === name) || value.files[0];
    setApplication(file.application);
    setFormValue(file.document || null);
    setYaml(file.yaml || "");
    setNewApplication("");
    setEditorError("");
  };

  const addApplication = () => {
    const file = {
      application: newApplication,
      document: {schemaVersion: 3, services: {}},
      yaml: "schemaVersion: 3\nservices: {}\n",
    };
    const next = {...document, files: [...document.files, file]};
    setDocument(next);
    showApplication(next, file.application);
  };

  const readDocument = async () => {
    const value = await managedServicesDocument();
    if (value?.ok !== true || !/^[0-9a-f]{64}$/.test(value.revision)) {
      throw new Error("The server did not return a valid document revision.");
    }
    if (!Array.isArray(value.files) || value.files.length === 0) {
      throw new Error("The server did not return the application files.");
    }
    setDocument(value);
    showApplication(value, application);
    setNeedsReload(false);
  };

  const loadDocument = async () => {
    if (editorRequest.current) return;
    editorRequest.current = true;
    try {
      await readDocument();
      if (!document) setEditorMode("form");
    } catch (reason) {
      setEditorError(message(reason));
    } finally {
      editorRequest.current = false;
    }
  };

  const saveDocument = () => {
    const file = document.split ? application : null;
    return submit(
      editorMode === "form"
        ? () => replaceManagedServicesJsonDocument(formValue, document.revision, file)
        : () => replaceManagedServicesDocument(yaml, document.revision, file),
    );
  };

  const submit = async (operation) => {
    if (editorRequest.current || needsReload || serviceBusy) return;
    editorRequest.current = true;
    setSaving(true);
    setEditorError("");
    setNeedsReload(true);
    try {
      await mutate(
        async () => {
          const receipt = await operation();
          if (receipt?.ok !== true) throw new Error("The server did not confirm the save.");
          return receipt;
        },
        {uncertainOnError: true},
      );
      try {
        await readDocument();
      } catch (reason) {
        setEditorError(`Save confirmed. Unable to reload the current revision. ${message(reason)}`);
      }
    } catch (reason) {
      setEditorError(
        `Save outcome is unknown. Reload the current revision before saving again. ${message(reason)}`,
      );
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
        actionDisabled={saving}
      />
      {!document && editorError ? <Alert variant="danger" isInline title={editorError} /> : null}
      <Gallery hasGutter>
        {services.map((service) => (
          <GalleryItem key={service.id}>
            <ServiceCard
              service={service}
              disabled={serviceBusy}
              onMode={(serviceId, mode) => mutate(() => setManagedServiceMode(serviceId, mode))}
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
            <p className="nas-muted">
              The form below is generated from the same JSON Schema used by the V2 compiler. Raw
              YAML remains available for advanced edits.
            </p>
            {editorError ? (
              <Alert variant={needsReload ? "warning" : "danger"} isInline title={editorError} />
            ) : null}
            {document.split ? (
              <div className="nas-actions">
                <FormSelect
                  aria-label="Application file"
                  value={application}
                  isDisabled={saving || needsReload}
                  onChange={(_event, value) => showApplication(document, value)}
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
                  onClick={addApplication}
                  isDisabled={
                    saving ||
                    needsReload ||
                    !isApplicationName(newApplication) ||
                    document.files.some((file) => file.application === newApplication)
                  }
                >
                  Add application
                </Button>
              </div>
            ) : (
              <div className="nas-actions">
                <Button
                  variant="secondary"
                  onClick={() => submit(() => splitManagedServices(document.revision))}
                  isDisabled={saving || serviceBusy || needsReload}
                >
                  Give each application its own file
                </Button>
              </div>
            )}
            <div className="nas-actions">
              <Button
                variant={editorMode === "form" ? "primary" : "secondary"}
                onClick={() => setEditorMode("form")}
              >
                Schema form
              </Button>
              <Button
                variant={editorMode === "yaml" ? "primary" : "secondary"}
                onClick={() => setEditorMode("yaml")}
              >
                Advanced YAML
              </Button>
            </div>
            {editorMode === "form" && formValue ? (
              <SchemaEditor schema={document.schema} value={formValue} onChange={setFormValue} />
            ) : (
              <TextArea
                value={yaml}
                onChange={(_event, value) => setYaml(value)}
                rows={24}
                resizeOrientation="vertical"
              />
            )}
            <div className="nas-actions">
              <Button
                onClick={saveDocument}
                isLoading={saving}
                isDisabled={
                  saving ||
                  serviceBusy ||
                  needsReload ||
                  (editorMode === "form" ? !formValue : !yaml)
                }
              >
                Validate, save, and reconcile
              </Button>
              {needsReload ? (
                <Button variant="secondary" onClick={loadDocument} isDisabled={saving}>
                  Reload current revision
                </Button>
              ) : null}
              <Button variant="link" onClick={() => setDocument(null)} isDisabled={saving}>
                Close
              </Button>
            </div>
          </CardBody>
        </Card>
      ) : null}
    </>
  );
}
