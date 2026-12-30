import React from "react";
import {Button, Title} from "@patternfly/react-core";

// children holds further actions, which stand before the one of actionLabel.
export function SectionHeader({title, hint, actionLabel, onAction, actionDisabled, children}) {
  return (
    <div className="nas-section-header">
      <div>
        <Title headingLevel="h2">{title}</Title>
        {hint ? <p>{hint}</p> : null}
      </div>
      {actionLabel || children ? (
        <div className="nas-header-actions">
          {children}
          {actionLabel ? (
            <Button variant="secondary" onClick={onAction} isDisabled={actionDisabled}>
              {actionLabel}
            </Button>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
