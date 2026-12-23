"use client";

import * as React from "react";

import { PlugIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";
import { loginThenReturnHere } from "@/lib/login-return";

type View =
  | { state: "loading" }
  | { state: "error"; message: string }
  | { state: "ready"; client: string; host: string; username: string; error: string }
  | { state: "sent" };

// The page an MCP client opens for its sign-in: the user approves or denies
// the client, and the browser goes back to it.
export default function OAuthAuthorizePage() {
  const [view, setView] = React.useState<View>({ state: "loading" });
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    if (!auth.getToken()) {
      loginThenReturnHere();
      return;
    }
    api.oauthAuthorizeInfo(window.location.search).then(
      (info) => {
        if ("redirect_to" in info) window.location.replace(info.redirect_to);
        else
          setView({
            state: "ready",
            client: info.client_name,
            host: info.redirect_host,
            username: info.username,
            error: "",
          });
      },
      (err) => {
        // A 401 has already cleared the session.
        if (auth.getToken()) setView({ state: "error", message: (err as Error).message });
        else loginThenReturnHere();
      },
    );
  }, []);

  async function decide(approve: boolean) {
    if (view.state !== "ready") return;
    setBusy(true);
    try {
      const { redirect_to } = await api.oauthAuthorizeDecide(window.location.search, approve);
      setView({ state: "sent" });
      window.location.replace(redirect_to);
    } catch (err) {
      if (!auth.getToken()) loginThenReturnHere();
      else setView({ ...view, error: (err as Error).message });
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="flex min-h-dvh items-center justify-center bg-muted/30 p-4" suppressHydrationWarning>
      {view.state === "loading" && <p className="text-muted-foreground text-sm">{t("Loading…")}</p>}
      {view.state === "sent" && (
        <p className="text-muted-foreground text-sm">{t("Done. You can close this tab and return to the client.")}</p>
      )}
      {view.state === "error" && (
        <Card className="w-full max-w-md">
          <CardHeader>
            <CardTitle>{t("This client cannot be connected")}</CardTitle>
            <CardDescription>{view.message}</CardDescription>
          </CardHeader>
        </Card>
      )}
      {view.state === "ready" && (
        <Card className="w-full max-w-md">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <PlugIcon className="size-4 shrink-0" />
              <span className="min-w-0 break-words">{t('Connect "{client}" to ARTEX?', { client: view.client })}</span>
            </CardTitle>
            <CardDescription>
              {t("Signed in as {user}. The answer goes to {host} on this computer.", {
                user: view.username,
                host: view.host,
              })}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3 text-sm">
            <ul className="list-disc space-y-1 pl-5">
              <li>{t("Reads tasks, findings, recorded traffic and reports")}</li>
              <li>{t("Creates tasks, starts retests and changes the status of findings")}</li>
              <li>{t("Cannot approve targets or commands, or delete findings")}</li>
            </ul>
            <p className="text-muted-foreground text-xs">
              {t("The client chose its own name. Allow it only if you started this sign-in yourself.")}
            </p>
            {view.error && (
              <p role="alert" className="break-words text-destructive">
                {view.error}
              </p>
            )}
          </CardContent>
          <CardFooter className="justify-end gap-2">
            <Button variant="outline" disabled={busy} onClick={() => decide(false)}>
              {t("Deny")}
            </Button>
            <Button disabled={busy} onClick={() => decide(true)}>
              {t("Allow")}
            </Button>
          </CardFooter>
        </Card>
      )}
    </main>
  );
}
