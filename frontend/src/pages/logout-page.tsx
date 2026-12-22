import { Button } from "@/components/ui/button";
import {
  Card,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { useUserContext } from "@/context/user-context";
import { useMutation } from "@tanstack/react-query";
import { type ReactNode, useEffect, useRef } from "react";
import { Trans, useTranslation } from "react-i18next";
import { Navigate, useLocation, useNavigate } from "react-router";
import { toast } from "sonner";
import {
  searchParamsFromObject,
  useScreenParams,
} from "@/lib/hooks/screen-params";
import { useApi } from "@/lib/hooks/api";
import { ChevronRight } from "lucide-react";

function getLogoutDetailsKey(reason?: string | null) {
  switch (reason) {
    case "no_client":
      return "logoutOidcNoClientSubtitle";
    case "plru_not_trusted":
      return "logoutOidcUntrustedRedirectSubtitle";
    case "plru_invalid":
      return "logoutOidcInvalidRedirectSubtitle";
    case "no_info":
      return "logoutOidcNoInfoSubtitle";
    case "oidc":
      return "logoutOidcSubtitle";
    default:
      return undefined;
  }
}

export const LogoutPage = () => {
  const { auth } = useUserContext();
  const { t } = useTranslation();
  const { search } = useLocation();
  const navigate = useNavigate();

  const { logout_reason, ...loginParams } = useScreenParams(
      new URLSearchParams(search),
  );

  const params = searchParamsFromObject(loginParams).toString();
  const loginUrl = `/login${params ? `?${params}` : ""}`;
  const { mutate, isPending, isSuccess } = useLogout(loginUrl);

  const detailsKey = getLogoutDetailsKey(logout_reason);

  if (!auth.authenticated) {
    return <Navigate to={loginUrl} replace />;
  }

  return (
      <LogoutCard
          title={t("logoutTitle")}
          isPending={isPending || isSuccess}
          onLogout={() => mutate()}
          onCancel={
            detailsKey
                ? () => navigate("/", { replace: true })
                : undefined
          }
          details={detailsKey ? t(detailsKey) : undefined}
      >
        <LogoutDescription />
      </LogoutCard>
  );
};

function useLogout(loginUrl: string) {
  const api = useApi();
  const { t } = useTranslation();
  const redirectTimer = useRef<number | null>(null);

  const mutation = useMutation({
    mutationFn: () => api.post("user/logout"),
    mutationKey: ["logout"],
    onSuccess: () => {
      toast.success(t("logoutSuccessTitle"), {
        description: t("logoutSuccessSubtitle"),
      });

      redirectTimer.current = window.setTimeout(() => {
        window.location.replace(loginUrl);
      }, 500);
    },
    onError: () => {
      toast.error(t("logoutFailTitle"), {
        description: t("logoutFailSubtitle"),
      });
    },
  });

  useEffect(() => {
    return () => {
      if (redirectTimer.current !== null) {
        window.clearTimeout(redirectTimer.current);
      }
    };
  }, []);

  return mutation;
}

interface LogoutCardProps {
  title: string;
  children: ReactNode;
  details?: ReactNode;
  isPending?: boolean;
  onLogout?: () => void;
  onCancel?: () => void;
}

function LogoutCard({
                      title,
                      children,
                      details,
                      isPending = false,
                      onLogout,
                      onCancel,
                    }: LogoutCardProps) {
  const { t } = useTranslation();

  return (
      <Card aria-live="polite">
        <CardHeader className="gap-1.5">
          <CardTitle className="text-xl">{title}</CardTitle>

          <CardDescription>{children}</CardDescription>

          {details && (
              <details className="group mt-2 text-muted-foreground">
                <summary className="flex cursor-pointer select-none list-none items-center gap-1.5 text-xs font-medium [&::-webkit-details-marker]:hidden">
                  <ChevronRight
                      className="size-3.5 transition-transform group-open:rotate-90"
                      aria-hidden="true"
                  />
                  {t("logoutDetailsTitle")}
                </summary>
                <p className="ml-1.5 mt-2 border-l pl-3 text-xs leading-relaxed">
                  {details}
                </p>
              </details>
          )}
        </CardHeader>

        {onLogout && (
            <CardFooter className="flex flex-col items-stretch gap-3">
              <Button
                  variant="destructive"
                  loading={isPending}
                  onClick={onLogout}
              >
                {t("logoutTitle")}
              </Button>

              {onCancel && (
                  <Button
                      variant="outline"
                      disabled={isPending}
                      onClick={onCancel}
                  >
                    {t("cancelTitle")}
                  </Button>
              )}
            </CardFooter>
        )}
      </Card>
  );
}

function LogoutDescription() {
  const { auth, oauth, tailscale } = useUserContext();
  const { t } = useTranslation();

  const subtitle = oauth.active
      ? "logoutOauthSubtitle"
      : auth.providerId === "tailscale"
          ? "logoutTailscaleSubtitle"
          : "logoutUsernameSubtitle";

  return (
      <Trans
          i18nKey={subtitle}
          t={t}
          components={{ code: <code /> }}
          values={{
            username: oauth.active ? auth.email : auth.username,
            provider: oauth.displayName,
            deviceName: tailscale.nodeName,
          }}
          shouldUnescape={true}
      />
  );
}