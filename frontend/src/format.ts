/** Time left as m:ss, or h:mm:ss from one hour. */
export function formatTimeLeft(ms: number): string {
  const total = Math.max(0, Math.ceil(ms / 1000));
  const hours = Math.floor(total / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const seconds = String(total % 60).padStart(2, "0");
  return hours > 0
    ? `${hours}:${String(minutes).padStart(2, "0")}:${seconds}`
    : `${minutes}:${seconds}`;
}

/** Local time, with the date added when it is not today. */
export function formatTime(
  time: string | number,
  today: string = new Date().toDateString(),
): string {
  const date = new Date(time);
  const clock = date.toLocaleTimeString();
  return date.toDateString() === today
    ? clock
    : `${date.toLocaleDateString()} ${clock}`;
}

export function shortenSession(session: string): string {
  return session.length > 12 ? `${session.slice(0, 8)}…` : session;
}

export function plural(count: number, noun: string): string {
  return `${count.toLocaleString()} ${noun}${count === 1 ? "" : "s"}`;
}
