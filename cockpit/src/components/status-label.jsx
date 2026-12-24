import React from "react";
import {Label} from "@patternfly/react-core";

const COLORS = {ok: "green", neutral: "grey", failed: "red"};

export function StatusLabel({ok, level = ok ? "ok" : "warning", children}) {
  return <Label color={COLORS[level] || "orange"}>{children}</Label>;
}
