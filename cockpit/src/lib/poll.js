// Answers can arrive out of order. One that is older than the last one is dropped.
export function newestOnly(load, {receive, fail}) {
  let asked = 0;
  let answered = 0;
  return {
    async refresh() {
      const request = ++asked;
      let value;
      let failed = false;
      try {
        value = await load();
      } catch (reason) {
        value = reason;
        failed = true;
      }
      if (request <= answered) return;
      answered = request;
      (failed ? fail : receive)(value);
    },
    drop() {
      answered = asked;
    },
  };
}

// Reads once, then on each interval while the page is visible, and again when it
// is shown. Returns the function that stops it.
export function pollWhileVisible(refresh, interval, page = document, timers = window) {
  const whenVisible = () => {
    if (!page.hidden) void refresh();
  };
  const timer = timers.setInterval(whenVisible, interval);
  page.addEventListener("visibilitychange", whenVisible);
  void refresh();
  return () => {
    timers.clearInterval(timer);
    page.removeEventListener("visibilitychange", whenVisible);
  };
}
