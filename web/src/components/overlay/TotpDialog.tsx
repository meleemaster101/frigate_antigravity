import { useCallback, useEffect, useState } from "react";
import axios from "axios";
import copy from "copy-to-clipboard";
import { QRCodeSVG } from "qrcode.react";
import { toast } from "sonner";
import { useTranslation } from "react-i18next";
import { LuCopy, LuShieldCheck } from "react-icons/lu";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "../ui/dialog";
import { Button } from "../ui/button";
import { Input } from "../ui/input";
import { Label } from "../ui/label";
import { Badge } from "../ui/badge";
import ActivityIndicator from "../indicators/activity-indicator";

type TotpDialogProps = {
  show: boolean;
  username?: string;
  onClose: () => void;
  onStatusChange?: (enabled: boolean) => void;
};

type DialogStep =
  | "loading"
  | "setup_password"
  | "setup_verify"
  | "recovery_codes"
  | "enabled";

type EnabledAction = "none" | "regenerate" | "disable";

export default function TotpDialog({
  show,
  username,
  onClose,
  onStatusChange,
}: TotpDialogProps) {
  const { t } = useTranslation(["views/settings", "common"]);
  const [step, setStep] = useState<DialogStep>("loading");
  const [enabledAction, setEnabledAction] = useState<EnabledAction>("none");
  const [recoveryRemaining, setRecoveryRemaining] = useState<number>(0);

  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [secret, setSecret] = useState("");
  const [otpauthUri, setOtpauthUri] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [isSubmitting, setIsSubmitting] = useState(false);

  const extractError = useCallback(
    (err: unknown): string => {
      if (axios.isAxiosError(err)) {
        return (
          err.response?.data?.message ||
          err.response?.data?.detail ||
          t("users.dialog.totp.errorGeneric")
        );
      }
      return t("users.dialog.totp.errorGeneric");
    },
    [t],
  );

  const resetFormFields = useCallback(() => {
    setPassword("");
    setCode("");
    setErrorMessage(null);
    setEnabledAction("none");
  }, []);

  useEffect(() => {
    if (!show || !username) {
      if (!show) {
        resetFormFields();
        setSecret("");
        setOtpauthUri("");
        setRecoveryCodes([]);
      }
      return;
    }

    let cancelled = false;
    setStep("loading");
    resetFormFields();
    setSecret("");
    setOtpauthUri("");
    setRecoveryCodes([]);

    axios
      .get(`users/${encodeURIComponent(username)}/totp`)
      .then((res) => {
        if (cancelled) return;
        const isEnabled = res.data?.enabled === true;
        setRecoveryRemaining(Number(res.data?.recovery_codes_remaining ?? 0));
        setStep(isEnabled ? "enabled" : "setup_password");
      })
      .catch((err) => {
        if (cancelled) return;
        setErrorMessage(extractError(err));
        setStep("setup_password");
      });

    return () => {
      cancelled = true;
    };
  }, [show, username, extractError, resetFormFields]);

  const handleStartSetup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!username || !password) return;

    setIsSubmitting(true);
    setErrorMessage(null);
    try {
      const res = await axios.post(
        `users/${encodeURIComponent(username)}/totp/setup`,
        { password },
      );
      setSecret(res.data.secret);
      setOtpauthUri(res.data.otpauth_uri);
      setPassword("");
      setCode("");
      setStep("setup_verify");
    } catch (err) {
      setErrorMessage(extractError(err));
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleEnableTotp = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!username || !code.trim()) return;

    setIsSubmitting(true);
    setErrorMessage(null);
    try {
      const res = await axios.post(
        `users/${encodeURIComponent(username)}/totp/enable`,
        { code: code.trim() },
      );
      const codes: string[] = Array.isArray(res.data?.recovery_codes)
        ? res.data.recovery_codes
        : [];
      setRecoveryCodes(codes);
      setRecoveryRemaining(codes.length);
      setCode("");
      setSecret("");
      setOtpauthUri("");
      setStep("recovery_codes");
      onStatusChange?.(true);
      toast.success(t("users.toast.success.totpEnabled"), {
        position: "top-center",
      });
    } catch (err) {
      setErrorMessage(extractError(err));
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleRegenerateCodes = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!username || !password || !code.trim()) return;

    setIsSubmitting(true);
    setErrorMessage(null);
    try {
      const res = await axios.post(
        `users/${encodeURIComponent(username)}/totp/recovery-codes`,
        { password, code: code.trim() },
      );
      const codes: string[] = Array.isArray(res.data?.recovery_codes)
        ? res.data.recovery_codes
        : [];
      setRecoveryCodes(codes);
      setRecoveryRemaining(codes.length);
      resetFormFields();
      setStep("recovery_codes");
      toast.success(t("users.toast.success.totpCodesRegenerated"), {
        position: "top-center",
      });
    } catch (err) {
      setErrorMessage(extractError(err));
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleDisableTotp = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!username || !password || !code.trim()) return;

    setIsSubmitting(true);
    setErrorMessage(null);
    try {
      await axios.post(`users/${encodeURIComponent(username)}/totp/disable`, {
        password,
        code: code.trim(),
      });
      resetFormFields();
      setRecoveryRemaining(0);
      setStep("setup_password");
      onStatusChange?.(false);
      toast.success(t("users.toast.success.totpDisabled"), {
        position: "top-center",
      });
    } catch (err) {
      setErrorMessage(extractError(err));
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleCopyKey = () => {
    if (!secret) return;
    copy(secret);
    toast.success(t("users.dialog.totp.keyCopied"), {
      position: "top-center",
    });
  };

  const handleCopyCodes = () => {
    if (recoveryCodes.length === 0) return;
    copy(recoveryCodes.join("\n"));
    toast.success(t("users.dialog.totp.codesCopied"), {
      position: "top-center",
    });
  };

  return (
    <Dialog
      open={show}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
    >
      <DialogContent className="sm:max-w-[440px]">
        <DialogHeader className="space-y-2">
          <DialogTitle className="flex items-center gap-2">
            <LuShieldCheck className="size-5 text-primary" />
            {t("users.dialog.totp.title")}
          </DialogTitle>
          <DialogDescription>{t("users.dialog.totp.desc")}</DialogDescription>
        </DialogHeader>

        {step === "loading" && (
          <div className="flex items-center justify-center py-8">
            <ActivityIndicator />
          </div>
        )}

        {step === "setup_password" && (
          <form onSubmit={handleStartSetup} className="space-y-4 pt-2">
            <p className="text-sm text-muted-foreground">
              {t("users.dialog.totp.setupIntro")}
            </p>
            <div className="space-y-2">
              <Label htmlFor="totp-setup-password">
                {t("users.dialog.form.currentPassword.title")}
              </Label>
              <Input
                id="totp-setup-password"
                type="password"
                autoComplete="current-password"
                autoFocus
                placeholder={t("users.dialog.form.currentPassword.placeholder")}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </div>
            {errorMessage && (
              <div className="rounded-md bg-destructive/10 p-3 text-sm text-destructive">
                {errorMessage}
              </div>
            )}
            <DialogFooter>
              <Button
                type="button"
                onClick={onClose}
                disabled={isSubmitting}
                aria-label={t("button.cancel", { ns: "common" })}
              >
                {t("button.cancel", { ns: "common" })}
              </Button>
              <Button
                type="submit"
                variant="select"
                disabled={isSubmitting || !password}
                aria-label={t("users.dialog.totp.startSetup")}
              >
                {isSubmitting && <ActivityIndicator className="mr-2 size-4" />}
                {t("users.dialog.totp.startSetup")}
              </Button>
            </DialogFooter>
          </form>
        )}

        {step === "setup_verify" && (
          <form onSubmit={handleEnableTotp} className="space-y-4 pt-2">
            <p className="text-sm text-muted-foreground">
              {t("users.dialog.totp.scanQr")}
            </p>
            <div className="flex justify-center">
              <div className="rounded-lg bg-white p-3">
                <QRCodeSVG value={otpauthUri} size={192} includeMargin />
              </div>
            </div>
            <div className="space-y-1.5">
              <Label>{t("users.dialog.totp.manualKey")}</Label>
              <div className="flex items-center gap-2">
                <code className="flex-1 overflow-x-auto rounded-md border border-border bg-muted px-3 py-2 font-mono text-xs tracking-wider">
                  {secret}
                </code>
                <Button
                  type="button"
                  size="icon"
                  variant="outline"
                  onClick={handleCopyKey}
                  aria-label={t("users.dialog.totp.copyKey")}
                >
                  <LuCopy className="size-4" />
                </Button>
              </div>
            </div>
            <div className="space-y-2">
              <Label htmlFor="totp-verify-code">
                {t("users.dialog.totp.verifyCode")}
              </Label>
              <Input
                id="totp-verify-code"
                inputMode="numeric"
                autoComplete="one-time-code"
                autoFocus
                placeholder={t("users.dialog.totp.verifyPlaceholder")}
                value={code}
                onChange={(e) => setCode(e.target.value)}
              />
            </div>
            {errorMessage && (
              <div className="rounded-md bg-destructive/10 p-3 text-sm text-destructive">
                {errorMessage}
              </div>
            )}
            <DialogFooter>
              <Button
                type="button"
                onClick={onClose}
                disabled={isSubmitting}
                aria-label={t("button.cancel", { ns: "common" })}
              >
                {t("button.cancel", { ns: "common" })}
              </Button>
              <Button
                type="submit"
                variant="select"
                disabled={isSubmitting || !code.trim()}
                aria-label={t("users.dialog.totp.verifyAndEnable")}
              >
                {isSubmitting && <ActivityIndicator className="mr-2 size-4" />}
                {t("users.dialog.totp.verifyAndEnable")}
              </Button>
            </DialogFooter>
          </form>
        )}

        {step === "recovery_codes" && (
          <div className="space-y-4 pt-2">
            <div className="space-y-1">
              <p className="text-sm font-medium">
                {t("users.dialog.totp.recoveryTitle")}
              </p>
              <p className="text-sm text-muted-foreground">
                {t("users.dialog.totp.recoveryWarning")}
              </p>
            </div>
            <div className="grid grid-cols-2 gap-2 rounded-md border border-border bg-muted/50 p-3">
              {recoveryCodes.map((rc) => (
                <code
                  key={rc}
                  className="text-center font-mono text-sm tracking-wider"
                >
                  {rc}
                </code>
              ))}
            </div>
            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={handleCopyCodes}
                aria-label={t("users.dialog.totp.copyCodes")}
              >
                <LuCopy className="mr-2 size-4" />
                {t("users.dialog.totp.copyCodes")}
              </Button>
              <Button
                type="button"
                variant="select"
                onClick={() => {
                  setRecoveryCodes([]);
                  onClose();
                }}
                aria-label={t("users.dialog.totp.done")}
              >
                {t("users.dialog.totp.done")}
              </Button>
            </DialogFooter>
          </div>
        )}

        {step === "enabled" && (
          <div className="space-y-4 pt-2">
            <div className="flex items-center justify-between rounded-md border border-border bg-muted/50 p-3">
              <div className="flex items-center gap-2">
                <Badge className="bg-primary/20 text-primary hover:bg-primary/30">
                  {t("users.dialog.totp.statusActive")}
                </Badge>
                <span className="text-sm text-muted-foreground">
                  {t("users.dialog.totp.recoveryRemaining", {
                    count: recoveryRemaining,
                  })}
                </span>
              </div>
            </div>

            {enabledAction === "none" && (
              <>
                <div className="flex flex-col gap-2">
                  <Button
                    type="button"
                    variant="outline"
                    onClick={() => {
                      resetFormFields();
                      setEnabledAction("regenerate");
                    }}
                    aria-label={t("users.dialog.totp.regenerate")}
                  >
                    {t("users.dialog.totp.regenerate")}
                  </Button>
                  <Button
                    type="button"
                    variant="destructive"
                    onClick={() => {
                      resetFormFields();
                      setEnabledAction("disable");
                    }}
                    aria-label={t("users.dialog.totp.disable")}
                  >
                    {t("users.dialog.totp.disable")}
                  </Button>
                </div>
                <DialogFooter>
                  <Button
                    type="button"
                    onClick={onClose}
                    aria-label={t("users.dialog.totp.done")}
                  >
                    {t("users.dialog.totp.done")}
                  </Button>
                </DialogFooter>
              </>
            )}

            {enabledAction === "regenerate" && (
              <form onSubmit={handleRegenerateCodes} className="space-y-4">
                <p className="text-sm text-muted-foreground">
                  {t("users.dialog.totp.regenerateDesc")}
                </p>
                <div className="space-y-2">
                  <Label htmlFor="totp-regen-password">
                    {t("users.dialog.form.currentPassword.title")}
                  </Label>
                  <Input
                    id="totp-regen-password"
                    type="password"
                    autoComplete="current-password"
                    autoFocus
                    placeholder={t(
                      "users.dialog.form.currentPassword.placeholder",
                    )}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="totp-regen-code">
                    {t("users.dialog.totp.verifyCode")}
                  </Label>
                  <Input
                    id="totp-regen-code"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    placeholder={t("users.dialog.totp.verifyPlaceholder")}
                    value={code}
                    onChange={(e) => setCode(e.target.value)}
                  />
                </div>
                {errorMessage && (
                  <div className="rounded-md bg-destructive/10 p-3 text-sm text-destructive">
                    {errorMessage}
                  </div>
                )}
                <DialogFooter>
                  <Button
                    type="button"
                    onClick={() => resetFormFields()}
                    disabled={isSubmitting}
                    aria-label={t("button.cancel", { ns: "common" })}
                  >
                    {t("button.cancel", { ns: "common" })}
                  </Button>
                  <Button
                    type="submit"
                    variant="select"
                    disabled={isSubmitting || !password || !code.trim()}
                    aria-label={t("users.dialog.totp.regenerateConfirm")}
                  >
                    {isSubmitting && (
                      <ActivityIndicator className="mr-2 size-4" />
                    )}
                    {t("users.dialog.totp.regenerateConfirm")}
                  </Button>
                </DialogFooter>
              </form>
            )}

            {enabledAction === "disable" && (
              <form onSubmit={handleDisableTotp} className="space-y-4">
                <p className="text-sm text-muted-foreground">
                  {t("users.dialog.totp.disableDesc")}
                </p>
                <div className="space-y-2">
                  <Label htmlFor="totp-disable-password">
                    {t("users.dialog.form.currentPassword.title")}
                  </Label>
                  <Input
                    id="totp-disable-password"
                    type="password"
                    autoComplete="current-password"
                    autoFocus
                    placeholder={t(
                      "users.dialog.form.currentPassword.placeholder",
                    )}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="totp-disable-code">
                    {t("users.dialog.totp.codeOrRecovery")}
                  </Label>
                  <Input
                    id="totp-disable-code"
                    autoComplete="one-time-code"
                    placeholder={t(
                      "users.dialog.totp.codeOrRecoveryPlaceholder",
                    )}
                    value={code}
                    onChange={(e) => setCode(e.target.value)}
                  />
                </div>
                {errorMessage && (
                  <div className="rounded-md bg-destructive/10 p-3 text-sm text-destructive">
                    {errorMessage}
                  </div>
                )}
                <DialogFooter>
                  <Button
                    type="button"
                    onClick={() => resetFormFields()}
                    disabled={isSubmitting}
                    aria-label={t("button.cancel", { ns: "common" })}
                  >
                    {t("button.cancel", { ns: "common" })}
                  </Button>
                  <Button
                    type="submit"
                    variant="destructive"
                    disabled={isSubmitting || !password || !code.trim()}
                    aria-label={t("users.dialog.totp.disableConfirm")}
                  >
                    {isSubmitting && (
                      <ActivityIndicator className="mr-2 size-4" />
                    )}
                    {t("users.dialog.totp.disableConfirm")}
                  </Button>
                </DialogFooter>
              </form>
            )}
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}
