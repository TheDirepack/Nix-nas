import {useEffect, useMemo, useState} from "react";
import {message} from "../lib/format.js";
import {newestOnly, pollWhileVisible} from "../lib/poll.js";

// load must keep its identity between renders.
export function usePoll(load, interval) {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const reader = useMemo(
    () =>
      newestOnly(load, {
        receive: (value) => {
          setData(value);
          setError("");
        },
        fail: (reason) => setError(message(reason)),
      }),
    [load],
  );
  useEffect(() => {
    const stop = pollWhileVisible(reader.refresh, interval);
    return () => {
      stop();
      reader.drop();
    };
  }, [reader, interval]);
  return {data, error, refresh: reader.refresh};
}
