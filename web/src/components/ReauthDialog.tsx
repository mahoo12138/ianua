import { FingerprintIcon } from "lucide-react";
import { useEffect, useState } from "react";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogClose,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogPanel,
  DialogPopup,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { toastManager } from "@/components/ui/toast";
import { ApiError, api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { useI18n } from "@/lib/i18n";
import { isWebAuthnSupported, prepRequestOptions, serializeAssertion } from "@/lib/webauthn";

export function ReauthDialog() {
  const { bootstrap, reauthOpen, setReauthOpen, completeReauth } = useAuth();
  const { t, translateError } = useI18n();
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  const [errMsg, setErrMsg] = useState("");

  useEffect(() => {
    if (reauthOpen) {
      setPassword("");
      setErrMsg("");
      setSubmitting(false);
      setPasskeyBusy(false);
    }
  }, [reauthOpen]);

  const hasPassword = bootstrap?.user?.has_password ?? true;
  const canPasskey = Boolean(bootstrap?.user?.has_passkey) && isWebAuthnSupported();

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!password) {
      setErrMsg(t("errors.current_password_invalid"));
      return;
    }
    setSubmitting(true);
    setErrMsg("");
    try {
      const res = await api.reauth(password);
      toastManager.add({ title: t("reauth.passedFlash"), type: "success" });
      completeReauth(res.privileged_until);
    } catch (err) {
      setErrMsg(translateError(err));
    } finally {
      setSubmitting(false);
    }
  };

  const handlePasskeyReauth = async () => {
    setPasskeyBusy(true);
    setErrMsg("");
    try {
      const begin = await api.beginReauthWebAuthn();
      const cred = (await navigator.credentials.get({
        publicKey: prepRequestOptions(begin.publicKey),
      })) as PublicKeyCredential | null;
      if (!cred) {
        setPasskeyBusy(false);
        return;
      }
      const res = await api.finishReauthWebAuthn({
        challenge_id: begin.challenge_id,
        credential: serializeAssertion(cred),
      });
      toastManager.add({ title: t("reauth.passedFlash"), type: "success" });
      completeReauth(res.privileged_until);
    } catch (err) {
      if (err instanceof ApiError) {
        setErrMsg(translateError(err));
      } else if (
        err instanceof DOMException &&
        (err.name === "AbortError" || err.name === "NotAllowedError")
      ) {
        // canceled by user
      } else {
        setErrMsg(t("errors.webauthn_invalid"));
      }
    } finally {
      setPasskeyBusy(false);
    }
  };

  return (
    <Dialog onOpenChange={setReauthOpen} open={reauthOpen}>
      <DialogPopup>
        <form className="contents" onSubmit={handleSubmit}>
          <DialogHeader>
            <DialogTitle>{t("reauth.title")}</DialogTitle>
            <DialogDescription>{t("reauth.desc")}</DialogDescription>
          </DialogHeader>
          <DialogPanel>
            <div className="flex flex-col gap-4">
              {errMsg && (
                <Alert variant="error">
                  <AlertDescription>{errMsg}</AlertDescription>
                </Alert>
              )}
              {hasPassword && (
                <>
                  <input
                    aria-hidden="true"
                    autoComplete="username"
                    className="hidden"
                    readOnly
                    type="text"
                    value={bootstrap?.user?.email ?? ""}
                  />
                  <div className="flex flex-col gap-2">
                    <Label htmlFor="reauth-password">{t("reauth.passwordLabel")}</Label>
                    <Input
                      autoComplete="current-password"
                      autoFocus
                      id="reauth-password"
                      onChange={(e) => setPassword(e.target.value)}
                      required
                      type="password"
                      value={password}
                    />
                  </div>
                </>
              )}

              {canPasskey && (
                <div className="space-y-2">
                  {hasPassword && (
                    <div className="flex items-center gap-3 text-xs text-muted-foreground">
                      <div className="h-px flex-1 bg-border" />
                      <span>{t("reauth.passkeyDivider")}</span>
                      <div className="h-px flex-1 bg-border" />
                    </div>
                  )}
                  <Button
                    className="w-full"
                    disabled={submitting}
                    loading={passkeyBusy}
                    onClick={handlePasskeyReauth}
                    type="button"
                    variant={hasPassword ? "outline" : "default"}
                  >
                    <FingerprintIcon className="size-4" />
                    {passkeyBusy ? t("reauth.passkeyWaiting") : t("reauth.passkeyBtn")}
                  </Button>
                </div>
              )}
            </div>
          </DialogPanel>
          <DialogFooter>
            <DialogClose render={<Button variant="outline" />}>{t("common.cancel")}</DialogClose>
            {hasPassword && (
              <Button disabled={passkeyBusy} loading={submitting} type="submit">
                {submitting ? t("reauth.verifying") : t("reauth.submit")}
              </Button>
            )}
          </DialogFooter>
        </form>
      </DialogPopup>
    </Dialog>
  );
}
