import React from "react";
import {Button, Card, CardBody, CardHeader, CardTitle} from "@patternfly/react-core";

// This page runs in a frame of Cockpit. Other applications refuse to be framed.
function linkTarget(url) {
  return url.startsWith("/cockpit/") ? "_top" : "_blank";
}

export function LinkCard({entry}) {
  return (
    <Card isCompact>
      <CardHeader>
        <CardTitle>{entry.label}</CardTitle>
      </CardHeader>
      <CardBody>
        {entry.description ? <p>{entry.description}</p> : null}
        <Button
          component="a"
          href={entry.url}
          target={linkTarget(entry.url)}
          rel="noopener noreferrer"
          variant="link"
          isInline
        >
          Open
        </Button>
      </CardBody>
    </Card>
  );
}
