import React, {useMemo, useState} from "react";
import {Gallery, GalleryItem, Title} from "@patternfly/react-core";
import {LinkCard} from "../components/link-card.jsx";
import {PresetDialog} from "../components/preset-dialog.jsx";
import {SectionHeader} from "../components/section-header.jsx";
import {managedApplicationLinks, managedServiceRows, staticLinks} from "../view-model.js";

export function ApplicationsPage({data, mutate, busy}) {
  const [adding, setAdding] = useState(false);
  const managed = managedApplicationLinks(data || {});
  const staticEntries = staticLinks(data || {});
  const grouped = useMemo(() => {
    const result = new Map();
    for (const entry of managed) {
      if (!result.has(entry.category)) result.set(entry.category, []);
      result.get(entry.category).push(entry);
    }
    return result;
  }, [managed]);
  return (
    <>
      <SectionHeader
        title="Applications"
        hint="Application links are projected from Managed Services V2 route metadata; Caddy still enforces authorization on every request."
        actionLabel="Add from a preset"
        onAction={() => setAdding(true)}
        actionDisabled={!data?.protectedReady}
      />
      {adding ? (
        <PresetDialog
          installed={managedServiceRows(data || {}).map((service) => service.id)}
          busy={busy}
          mutate={mutate}
          onClose={() => setAdding(false)}
        />
      ) : null}
      {[...grouped.entries()].map(([category, entries]) => (
        <section key={category} className="nas-section">
          <Title headingLevel="h3">{category}</Title>
          <Gallery hasGutter minWidths={{default: "100%", sm: "260px"}}>
            {entries.map((entry) => (
              <GalleryItem key={entry.id}>
                <LinkCard entry={entry} />
              </GalleryItem>
            ))}
          </Gallery>
        </section>
      ))}
      <section className="nas-section">
        <Title headingLevel="h3">Platform tools</Title>
        <Gallery hasGutter minWidths={{default: "100%", sm: "260px"}}>
          {staticEntries.map((entry) => (
            <GalleryItem key={entry.key}>
              <LinkCard entry={entry} />
            </GalleryItem>
          ))}
        </Gallery>
      </section>
    </>
  );
}
