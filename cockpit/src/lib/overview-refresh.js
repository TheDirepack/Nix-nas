export function overviewRefresh(load, {loading, receive, fail}) {
  let inFlight;
  let repeat = false;

  return function refresh(afterMutation = false) {
    if (inFlight) {
      if (afterMutation) repeat = true;
      return inFlight;
    }

    loading(true);
    inFlight = Promise.resolve().then(async () => {
      try {
        do {
          repeat = false;
          try {
            const data = await load();
            if (!repeat) receive(data);
          } catch (reason) {
            if (!repeat) fail(reason);
          }
        } while (repeat);
      } finally {
        inFlight = undefined;
        loading(false);
      }
    });
    return inFlight;
  };
}
