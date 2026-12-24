// The life of one confirmed action: asked, running, then closed, refused or of
// unknown outcome. A refused action can be corrected and confirmed again. One of
// unknown outcome may have taken effect, so it is never offered again here.
export const noConfirmation = null;

export function confirmationReducer(state, event) {
  switch (event.type) {
    case "ask":
      return state?.phase === "running" ? state : {...event.question, phase: "asked", error: ""};
    case "run":
      return state && {...state, phase: "running", error: ""};
    case "refused":
    case "unknown":
      return state && {...state, phase: event.type, error: event.error};
    case "done":
      return noConfirmation;
    case "cancel":
      // The action goes on after the dialog, so its result must stay visible.
      return state?.phase === "running" ? state : noConfirmation;
    default:
      throw new Error(`Unknown confirmation event ${event.type}`);
  }
}
