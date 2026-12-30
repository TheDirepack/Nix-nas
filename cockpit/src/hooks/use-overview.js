import {useCallback, useEffect, useMemo, useRef, useState} from "react";
import {api} from "../api.js";
import {message} from "../lib/format.js";
import {overviewRefresh} from "../lib/overview-refresh.js";

const POLL_INTERVAL = 10_000;
const SETTLE_DELAY = 5_000;

export function useOverview() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [lastUpdated, setLastUpdated] = useState(null);

  const runRefresh = useMemo(
    () =>
      overviewRefresh(() => api(["overview"]), {
        loading: setLoading,
        receive: (overview) => {
          setData(overview);
          setError("");
          setLastUpdated(new Date());
        },
        fail: (reason) => setError(message(reason)),
      }),
    [],
  );
  const refresh = useCallback(() => runRefresh(), [runRefresh]);
  const settling = useRef();
  const refreshAfterMutation = useCallback(() => {
    // A started unit takes its lock a moment later.
    window.clearTimeout(settling.current);
    settling.current = window.setTimeout(() => void runRefresh(), SETTLE_DELAY);
    return runRefresh(true);
  }, [runRefresh]);
  useEffect(() => () => window.clearTimeout(settling.current), []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  // Follow work that runs elsewhere, and catch up when the page is shown again.
  const unsettled = Boolean(
    data && (data.protectedReady === false || data.operations?.busyClasses?.length),
  );
  useEffect(() => {
    if (!unsettled) return undefined;
    const timer = window.setInterval(() => {
      if (!document.hidden) void refresh();
    }, POLL_INTERVAL);
    return () => window.clearInterval(timer);
  }, [unsettled, refresh]);
  useEffect(() => {
    const shown = () => {
      if (!document.hidden) void refresh();
    };
    document.addEventListener("visibilitychange", shown);
    return () => document.removeEventListener("visibilitychange", shown);
  }, [refresh]);

  return {data, loading, error, lastUpdated, refresh, refreshAfterMutation};
}
