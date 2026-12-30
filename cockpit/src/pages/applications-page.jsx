import React, {useMemo} from "react";
import {Alert, Gallery, GalleryItem, Title} from "@patternfly/react-core";
import {LinkCard} from "../components/link-card.jsx";
import {SectionHeader} from "../components/section-header.jsx";
import {managedApplicationLinks, staticLinks} from "../view-model.js";

function LinkGallery({entries}) {
  return (
    <Gallery hasGutter minWidths={{default: "100%", sm: "260px"}}>
      {entries.map((entry) => (
        <GalleryItem key={entry.id || entry.key}>
          <LinkCard entry={entry} />
        </GalleryItem>
      ))}
    </Gallery>
  );
}

export function ApplicationsPage({data}) {
  const managed = managedApplicationLinks(data || {});
  const staticEntries = staticLinks(data || {});
  const direct = staticEntries.filter((entry) => entry.direct);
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
        hint="Application links are projected from Managed Services V2 route metadata; Caddy still enforces authorization on every request. Add and change applications under Managed services."
      />
      {[...grouped.entries()].map(([category, entries]) => (
        <section key={category} className="nas-section">
          <Title headingLevel="h3">{category}</Title>
          <LinkGallery entries={entries} />
        </section>
      ))}
      <section className="nas-section">
        <Title headingLevel="h3">Platform tools</Title>
        <LinkGallery entries={staticEntries.filter((entry) => !entry.direct)} />
      </section>
      {direct.length ? (
        <section className="nas-section">
          <Title headingLevel="h3">Direct system tools</Title>
          <Alert
            variant="warning"
            isInline
            title="Changes here bypass Managed services"
            className="nas-section-warning"
          >
            Managed services does not record what you change on these pages, and can undo it when it
            next applies its settings. Use them to inspect, and for what Managed services does not
            run.
          </Alert>
          <LinkGallery entries={direct} />
        </section>
      ) : null}
    </>
  );
}
