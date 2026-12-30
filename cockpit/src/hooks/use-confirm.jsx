import React, {useReducer} from "react";
import {changeRejected} from "../api.js";
import {ConfirmDialog} from "../components/confirm-dialog.jsx";
import {confirmationReducer, noConfirmation} from "../lib/confirmation.js";
import {message} from "../lib/format.js";

// ask({title, text, facts, action}) opens the dialog. The optional facts are a
// list below the text. The action rejects when it fails.
export function useConfirm(busy) {
  const [state, dispatch] = useReducer(confirmationReducer, noConfirmation);
  const confirm = async () => {
    dispatch({type: "run"});
    try {
      await state.action();
      dispatch({type: "done"});
    } catch (reason) {
      dispatch({type: changeRejected(reason) ? "refused" : "unknown", error: message(reason)});
    }
  };
  return {
    ask: (question) => dispatch({type: "ask", question}),
    dialog: state ? (
      <ConfirmDialog
        title={state.title}
        phase={state.phase}
        error={state.error}
        busy={busy}
        onConfirm={confirm}
        onCancel={() => dispatch({type: "cancel"})}
      >
        <p>{state.text}</p>
        {state.facts ? (
          <ul>
            {state.facts.map((fact, index) => (
              <li key={`${index}-${fact}`}>{fact}</li>
            ))}
          </ul>
        ) : null}
      </ConfirmDialog>
    ) : null,
  };
}
