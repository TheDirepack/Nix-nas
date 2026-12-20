import {useCallback, useEffect, useMemo, useState} from "react";
import {api} from "../api.js";
import {message} from "../lib/format.js";
import {overviewRefresh} from "../lib/overview-refresh.js";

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
  const refreshAfterMutation = useCallback(() => runRefresh(true), [runRefresh]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  return {data, loading, error, lastUpdated, refresh, refreshAfterMutation};
}
