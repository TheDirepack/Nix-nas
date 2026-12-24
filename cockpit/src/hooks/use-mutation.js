import {useCallback, useRef, useState} from "react";
import {changeRejected} from "../api.js";
import {message} from "../lib/format.js";

export function useMutation(refresh) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [outcomeUnknown, setOutcomeUnknown] = useState(false);
  const [refreshError, setRefreshError] = useState("");
  const active = useRef(false);

  const mutate = useCallback(
    async (operation, {notice: done = "Operation completed."} = {}) => {
      if (active.current) throw new Error("Another operation is in progress.");
      active.current = true;
      setBusy(true);
      setError("");
      setNotice("");
      setOutcomeUnknown(false);
      setRefreshError("");
      try {
        let result;
        try {
          result = await operation();
        } catch (reason) {
          setOutcomeUnknown(!changeRejected(reason));
          setError(message(reason));
          throw reason;
        }
        setNotice(done);
        try {
          await refresh();
        } catch (reason) {
          setRefreshError(message(reason));
        }
        return result;
      } finally {
        active.current = false;
        setBusy(false);
      }
    },
    [refresh],
  );

  return {busy, error, notice, outcomeUnknown, refreshError, mutate};
}
