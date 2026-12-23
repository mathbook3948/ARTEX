// Where to go after signing in. The path is kept in this tab's sessionStorage,
// not in the login URL, so a link cannot choose it.
const KEY = "artex.login-return";
const HOME = "/function/tasks";

export function loginThenReturnHere(): void {
  sessionStorage.setItem(KEY, window.location.pathname + window.location.search);
  window.location.replace("/login");
}

export function takeLoginReturn(): string {
  const path = sessionStorage.getItem(KEY);
  sessionStorage.removeItem(KEY);
  return path ?? HOME;
}
