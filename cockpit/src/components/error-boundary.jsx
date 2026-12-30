import React from "react";
import {Alert, Button} from "@patternfly/react-core";
import {message} from "../lib/format.js";

// A page that fails to render leaves the rest of the application usable.
export class ErrorBoundary extends React.Component {
  state = {failed: false, error: null};

  static getDerivedStateFromError(error) {
    return {failed: true, error};
  }

  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <Alert variant="danger" isInline title="This page cannot be shown">
        <p>{message(this.state.error)}</p>
        <Button variant="secondary" onClick={() => this.setState({failed: false, error: null})}>
          Try again
        </Button>
      </Alert>
    );
  }
}
