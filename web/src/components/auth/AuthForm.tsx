"use client";

import * as React from "react";

import { getPostLoginUrl } from "@/api/auth-redirect";
import { cn } from "@/lib/utils";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import ActivityIndicator from "@/components/indicators/activity-indicator";
import axios, { AxiosError } from "axios";
import { Toaster } from "@/components/ui/sonner";
import { toast } from "sonner";
import {
  Form,
  FormControl,
  FormField,
  FormItem,
  FormLabel,
} from "@/components/ui/form";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import { AuthContext } from "@/context/auth-context";
import { useTranslation } from "react-i18next";
import useSWR from "swr";
import { LuExternalLink, LuShieldCheck } from "react-icons/lu";
import { useDocDomain } from "@/hooks/use-doc-domain";
import { Card, CardContent } from "@/components/ui/card";
import { Label } from "@/components/ui/label";

type UserAuthFormProps = React.HTMLAttributes<HTMLDivElement>;

export function UserAuthForm({ className, ...props }: UserAuthFormProps) {
  const { t } = useTranslation(["components/auth", "common"]);
  const { getLocaleDocUrl } = useDocDomain();
  const [isLoading, setIsLoading] = React.useState<boolean>(false);
  const [totpChallenge, setTotpChallenge] = React.useState<string | null>(null);
  const [totpCode, setTotpCode] = React.useState<string>("");
  const { login } = React.useContext(AuthContext);

  // need to use local fetcher because useSWR default fetcher is not set up in this context
  const fetcher = (path: string) => axios.get(path).then((res) => res.data);
  const { data } = useSWR("/auth/first_time_login", fetcher);
  const showFirstTimeLink = data?.admin_first_time_login === true;

  const formSchema = z.object({
    user: z.string().min(1, t("form.errors.usernameRequired")),
    password: z.string().min(1, t("form.errors.passwordRequired")),
  });

  const form = useForm<z.infer<typeof formSchema>>({
    resolver: zodResolver(formSchema),
    mode: "onChange",
    defaultValues: { user: "", password: "" },
  });

  const completeLogin = async () => {
    const profileRes = await axios.get("/profile", { withCredentials: true });
    login({
      username: profileRes.data.username,
      role: profileRes.data.role || "viewer",
    });
    window.location.href = getPostLoginUrl();
  };

  const onSubmit = async (values: z.infer<typeof formSchema>) => {
    setIsLoading(true);
    try {
      await axios.post(
        "/login",
        {
          user: values.user,
          password: values.password,
        },
        {
          headers: { "X-CSRF-TOKEN": 1 },
        },
      );
      await completeLogin();
    } catch (error) {
      if (axios.isAxiosError(error)) {
        const err = error as AxiosError<{
          totp_required?: boolean;
          totp_challenge?: string;
        }>;
        if (
          err.response?.status === 401 &&
          err.response?.data?.totp_required === true &&
          err.response?.data?.totp_challenge
        ) {
          form.setValue("password", "");
          setTotpChallenge(err.response.data.totp_challenge);
          setTotpCode("");
          setIsLoading(false);
          return;
        }
        if (err.response?.status === 429) {
          toast.error(t("form.errors.rateLimit"), {
            position: "top-center",
          });
        } else if (err.response?.status === 401) {
          toast.error(t("form.errors.loginFailed"), {
            position: "top-center",
          });
        } else {
          toast.error(t("form.errors.unknownError"), {
            position: "top-center",
          });
        }
      } else {
        toast.error(t("form.errors.webUnknownError"), {
          position: "top-center",
        });
      }

      setIsLoading(false);
    }
  };

  const onSubmitTotp = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!totpChallenge) return;

    const trimmed = totpCode.trim();
    if (!trimmed) {
      toast.error(t("form.errors.totpCodeRequired"), {
        position: "top-center",
      });
      return;
    }

    setIsLoading(true);
    try {
      await axios.post(
        "/login",
        {
          totp_challenge: totpChallenge,
          totp_code: trimmed,
        },
        {
          headers: { "X-CSRF-TOKEN": 1 },
        },
      );
      await completeLogin();
    } catch (error) {
      if (axios.isAxiosError(error)) {
        const err = error as AxiosError<{ totp_required?: boolean }>;
        if (err.response?.status === 429) {
          toast.error(t("form.errors.rateLimit"), {
            position: "top-center",
          });
        } else if (
          err.response?.status === 401 &&
          err.response?.data?.totp_required === true
        ) {
          toast.error(t("form.errors.totpInvalid"), {
            position: "top-center",
          });
        } else if (err.response?.status === 401) {
          toast.error(t("form.errors.totpExpired"), {
            position: "top-center",
          });
          form.setValue("password", "");
          setTotpChallenge(null);
          setTotpCode("");
        } else {
          toast.error(t("form.errors.unknownError"), {
            position: "top-center",
          });
        }
      } else {
        toast.error(t("form.errors.webUnknownError"), {
          position: "top-center",
        });
      }

      setIsLoading(false);
    }
  };

  if (totpChallenge) {
    return (
      <div className={cn("grid gap-6", className)} {...props}>
        <form onSubmit={onSubmitTotp} className="space-y-4">
          <div className="flex flex-col items-center space-y-2 text-center">
            <LuShieldCheck className="size-8 text-primary" />
            <h2 className="text-lg font-semibold">{t("form.totp.title")}</h2>
            <p className="text-sm text-muted-foreground">
              {t("form.totp.desc")}
            </p>
          </div>
          <div className="space-y-2">
            <Label htmlFor="totp-code">{t("form.totp.codeLabel")}</Label>
            <Input
              id="totp-code"
              className="w-full border border-input bg-background p-2 hover:bg-accent hover:text-accent-foreground dark:[color-scheme:dark]"
              autoFocus
              autoComplete="one-time-code"
              autoCapitalize="off"
              autoCorrect="off"
              spellCheck={false}
              placeholder={t("form.totp.codePlaceholder")}
              value={totpCode}
              onChange={(e) => setTotpCode(e.target.value)}
            />
          </div>
          <div className="flex flex-col gap-2 pt-3">
            <Button
              variant="select"
              disabled={isLoading}
              className="flex flex-1"
              type="submit"
              aria-label={t("form.totp.verify")}
            >
              {isLoading && <ActivityIndicator className="mr-2 h-4 w-4" />}
              {t("form.totp.verify")}
            </Button>
            <Button
              variant="outline"
              disabled={isLoading}
              type="button"
              onClick={() => {
                form.setValue("password", "");
                setTotpChallenge(null);
                setTotpCode("");
              }}
              aria-label={t("form.totp.back")}
            >
              {t("form.totp.back")}
            </Button>
          </div>
        </form>
        <Toaster />
      </div>
    );
  }

  return (
    <div className={cn("grid gap-6", className)} {...props}>
      <Form {...form}>
        <form onSubmit={form.handleSubmit(onSubmit)} className="space-y-4">
          <FormField
            name="user"
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t("form.user")}</FormLabel>
                <FormControl>
                  <Input
                    className="w-full border border-input bg-background p-2 hover:bg-accent hover:text-accent-foreground dark:[color-scheme:dark]"
                    autoFocus
                    autoCapitalize="off"
                    autoCorrect="off"
                    spellCheck="false"
                    {...field}
                  />
                </FormControl>
              </FormItem>
            )}
          />
          <FormField
            name="password"
            render={({ field }) => (
              <FormItem>
                <FormLabel>{t("form.password")}</FormLabel>
                <FormControl>
                  <Input
                    className="w-full border border-input bg-background p-2 hover:bg-accent hover:text-accent-foreground dark:[color-scheme:dark]"
                    type="password"
                    {...field}
                  />
                </FormControl>
              </FormItem>
            )}
          />
          <div className="flex flex-row gap-2 pt-5">
            <Button
              variant="select"
              disabled={isLoading}
              className="flex flex-1"
              aria-label={t("form.login")}
            >
              {isLoading && <ActivityIndicator className="mr-2 h-4 w-4" />}
              {t("form.login")}
            </Button>
          </div>
        </form>
      </Form>
      {showFirstTimeLink && (
        <Card className="mt-4 p-4 text-center text-sm">
          <CardContent className="p-2">
            <p className="mb-2 text-primary-variant">
              {t("form.firstTimeLogin")}
            </p>
            <a
              href={getLocaleDocUrl("configuration/authentication#onboarding")}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center text-primary"
            >
              {t("readTheDocumentation", { ns: "common" })}
              <LuExternalLink className="ml-2 size-3" />
            </a>
          </CardContent>
        </Card>
      )}
      <Toaster />
    </div>
  );
}
