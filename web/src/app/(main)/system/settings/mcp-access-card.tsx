"use client";

import * as React from "react";

import { PlugIcon } from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import type { MCPAccess } from "@/lib/types";

import { HelpPopover } from "./help-popover";

// MCPAccessCard shows how to connect Claude Code or Codex to this server and
// disconnects the clients that are connected.
export function MCPAccessCard() {
  const [access, setAccess] = React.useState<MCPAccess | null>(null);
  const [error, setError] = React.useState("");
  const [removing, setRemoving] = React.useState("");

  const load = React.useCallback(async () => {
    try {
      setAccess(await api.mcpAccess());
      setError("");
    } catch (err) {
      setError((err as Error).message);
    }
  }, []);
  React.useEffect(() => {
    void load();
  }, [load]);

  async function disconnect(id: string) {
    setRemoving(id);
    try {
      await api.mcpDisconnect(id);
      toast.success(t("Disconnected"));
    } catch (err) {
      toast.error((err as Error).message);
    }
    await load();
    setRemoving("");
  }

  const commands = access?.url
    ? [`claude mcp add --transport http artex ${access.url}`, `codex mcp add artex --url ${access.url}`]
    : [];

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <PlugIcon className="size-4" />
          {t("MCP access")}
        </CardTitle>
        <CardDescription>{t("Use findings from Claude Code, Codex and other MCP clients.")}</CardDescription>
        <CardAction>
          <HelpPopover
            label={t("MCP access")}
            paragraphs={[
              t(
                "Run one of the commands. Codex then opens the browser to sign in. For Claude Code, run claude mcp login artex next. No token needs to be copied.",
              ),
              t(
                "A client that is not used for 30 days, or a password change, ends the connection. Sign in again from the client.",
              ),
            ]}
          />
        </CardAction>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        {error && (
          <p role="alert" className="break-words text-destructive">
            {error}
          </p>
        )}
        {access && !access.url && (
          <p className="text-muted-foreground">
            {t(
              "MCP sign-in needs HTTPS or localhost. Set ARTEX_PUBLIC_URL to the HTTPS address of this server, or open an SSH tunnel to localhost.",
            )}
          </p>
        )}
        {commands.map((command) => (
          <div key={command} className="flex items-center gap-2">
            <code className="min-w-0 flex-1 overflow-x-auto whitespace-nowrap rounded bg-muted px-2 py-1.5 text-xs">
              {command}
            </code>
            <CopyButton text={command} />
          </div>
        ))}
        {access && access.grants.length === 0 && (
          <p className="text-muted-foreground text-xs">{t("No connected clients")}</p>
        )}
        {access && access.grants.length > 0 && (
          <ul className="divide-y">
            {access.grants.map((grant) => (
              <li key={grant.id} className="flex items-center justify-between gap-3 py-2">
                <div className="min-w-0">
                  <p className="truncate font-medium">{grant.client_name}</p>
                  <p className="text-muted-foreground text-xs">
                    {t("Connected {created} · last used {used}", {
                      created: formatShortDateTime(grant.created_at, { seconds: false }),
                      used: formatShortDateTime(grant.last_used_at, { seconds: false }),
                    })}
                  </p>
                </div>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={removing !== ""}
                  aria-label={t("Disconnect {client}", { client: grant.client_name })}
                  onClick={() => disconnect(grant.id)}
                >
                  {t("Disconnect")}
                </Button>
              </li>
            ))}
          </ul>
        )}
      </CardContent>
    </Card>
  );
}
