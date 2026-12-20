import React, {useRef, useState} from "react";
import {
  Alert,
  Button,
  Card,
  CardBody,
  CardHeader,
  CardTitle,
  Gallery,
  GalleryItem,
  TextArea,
} from "@patternfly/react-core";
import {
  managedServicesDocument,
  replaceManagedServicesDocument,
  replaceManagedServicesJsonDocument,
  setManagedServiceMode,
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
  const [formValue, setFormValue] = useState(null);
  const [yaml, setYaml] = useState("");
  const [editorMode, setEditorMode] = useState("form");
  const [editorError, setEditorError] = useState("");
  const [saving, setSaving] = useState(false);
  const [needsReload, setNeedsReload] = useState(false);
  const editorRequest = useRef(false);

  const readDocument = async () => {
    const value = await managedServicesDocument();
    if (value?.ok !== true || !/^[0-9a-f]{64}$/.test(value.revision)) {
      throw new Error("The server did not return a valid document revision.");
    }
    setDocument(value);
    setFormValue(value.document || null);
    setYaml(value.yaml || "");
    setEditorError("");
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

  const saveDocument = async () => {
    if (editorRequest.current || needsReload || serviceBusy) return;
    editorRequest.current = true;
    setSaving(true);
    setEditorError("");
    setNeedsReload(true);
    try {
      const operation =
        editorMode === "form"
          ? () => replaceManagedServicesJsonDocument(formValue, document.revision)
          : () => replaceManagedServicesDocument(yaml, document.revision);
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
        hint="/var/lib/nas-control/services.yaml is the sole mutable lifecycle authority."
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
