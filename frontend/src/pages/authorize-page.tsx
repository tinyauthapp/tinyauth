import {useUserContext} from "@/context/user-context";
import {Navigate, useLocation, useNavigate} from "react-router";
import {Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle,} from "@/components/ui/card";
import {Button} from "@/components/ui/button";
import {useApi} from "@/lib/hooks/api";
import {useTranslation} from "react-i18next";
import {TFunction} from "i18next";
import {Mail, MapPin, Phone, Shield, User, Users} from "lucide-react";
import {Tooltip, TooltipContent, TooltipTrigger,} from "@/components/ui/tooltip";
import {searchParamsFromObject, useScreenParams,} from "@/lib/hooks/screen-params";
import {type ReactNode, useCallback, useEffect, useRef, useState} from "react";
import {z} from "zod";
import {useAppContext} from "@/context/app-context";
import {toast} from "sonner";

type Scope = {
  id: string;
  name: string;
  description: string;
  icon: ReactNode;
};

const skipConsentResponseSchema = z.object({
  skip_consent: z.boolean(),
});

const scopeMapIconProps = {
  className: "stroke-muted-foreground stroke-[1.75] h-4",
};

const createScopeMap = (t: TFunction<"translation", undefined>): Scope[] => {
  return [
    {
      id: "openid",
      name: t("openidScopeName"),
      description: t("openidScopeDescription"),
      icon: <Shield {...scopeMapIconProps} />,
    },
    {
      id: "email",
      name: t("emailScopeName"),
      description: t("emailScopeDescription"),
      icon: <Mail {...scopeMapIconProps} />,
    },
    {
      id: "profile",
      name: t("profileScopeName"),
      description: t("profileScopeDescription"),
      icon: <User {...scopeMapIconProps} />,
    },
    {
      id: "groups",
      name: t("groupsScopeName"),
      description: t("groupsScopeDescription"),
      icon: <Users {...scopeMapIconProps} />,
    },
    {
      id: "phone",
      name: t("phoneScopeName"),
      description: t("phoneScopeDescription"),
      icon: <Phone {...scopeMapIconProps} />,
    },
    {
      id: "address",
      name: t("addressScopeName"),
      description: t("addressScopeDescription"),
      icon: <MapPin {...scopeMapIconProps} />,
    },
  ];
};

export const AuthorizePage = () => {
  const api = useApi();
  const { auth } = useUserContext();
  const { app, invalidate } = useAppContext();
  const { search } = useLocation();
  const { t } = useTranslation();
  const navigate = useNavigate();
  const [pending, setPending] = useState(false);
  const [checkedTicket, setCheckedTicket] = useState<string>();
  const submitted = useRef(false);

  const scopeMap = createScopeMap(t);

  const searchParams = new URLSearchParams(search);
  const screenParams = useScreenParams(searchParams);
  const { oidc_ticket: ticket, oidc_scope: scope } = screenParams;
  const invalidParams = screenParams.login_for !== "oidc" || !ticket || !scope;
  const requiresLogin =
    !auth.authenticated || screenParams.oidc_prompt === "login";
  const shouldCheckConsent =
    !invalidParams && !requiresLogin && !pending && checkedTicket !== ticket;
  const compiledParams = (() => {
    const params = searchParamsFromObject(screenParams).toString();
    if (params.length > 0) {
      return `?${params}`;
    }
    return "";
  })();

  const handleAuthorize = useCallback(() => {
    if (!ticket || submitted.current) return;

    submitted.current = true;
    setPending(true);

    let form: HTMLFormElement | undefined;
    try {
      void invalidate();

      form = document.createElement("form");
      form.method = "POST";
      form.action = api.getUri({
        url: "oidc/authorize-complete",
      });

      const fields = {
        morfo_ticket: ticket,
        csrf_token: app.csrf,
      };

      for (const [name, value] of Object.entries(fields)) {
        const input = document.createElement("input");
        input.type = "hidden";
        input.name = name;
        input.value = value;
        form.appendChild(input);
      }

      document.body.appendChild(form);
      form.submit();
    } catch {
      form?.remove();
      submitted.current = false;
      setPending(false);

      toast.error(t("authorizeFailTitle"), {
        description: t("authorizeFailSubtitle"),
      });
    }
  }, [api, app.csrf, invalidate, t, ticket]);

  useEffect(() => {
    if (!shouldCheckConsent) return;

    const controller = new AbortController();
    const { signal } = controller;

    const checkSkipConsent = async () => {
      try {
        if (screenParams.oidc_prompt == "login") return false;
        const res = await api.get("oidc/skip-consent", {
          params: { morfo_ticket: ticket },
          timeout: 5000,
          signal,
        });
        const parsed = skipConsentResponseSchema.safeParse(res.data);
        if (!signal.aborted && parsed.success && parsed.data.skip_consent) {
          handleAuthorize();
        }
      } catch {
        // Fall back to manual consent if the check fails.
      } finally {
        if (!signal.aborted) setCheckedTicket(ticket);
      }
    };

    void checkSkipConsent();

    return () => controller.abort();
  }, [api, handleAuthorize, shouldCheckConsent, ticket]);

  if (invalidParams) {
    return (
      <Navigate
        to={`/error?error=${encodeURIComponent(t("authorizeErrorInvalidParams"))}`}
        replace
      />
    );
  }

  if (requiresLogin) {
    return <Navigate to={`/login${compiledParams}`} replace />;
  }

  const scopes = scope.split(" ").filter((s) => s.trim() !== "");

  return (
    <Card>
      <CardHeader className="mb-2">
        <div className="flex flex-col gap-3 items-center justify-center text-center">
          <div className="bg-accent-foreground box-content text-muted text-xl font-bold font-sans rounded-lg size-8 p-2 flex items-center justify-center">
            {screenParams.oidc_name ? screenParams.oidc_name.slice(0, 1) : "U"}
          </div>
          <CardTitle className="text-xl">
            {t("authorizeCardTitle", {
              app: screenParams.oidc_name || "Unknown",
            })}
          </CardTitle>
          <CardDescription className="text-sm max-w-sm">
            {scopes.includes("openid")
              ? t("authorizeSubtitle")
              : t("authorizeSubtitleOAuth")}
          </CardDescription>
        </div>
      </CardHeader>
      {scopes.includes("openid") && (
        <CardContent className="mb-2">
          <div className="flex flex-wrap gap-2 items-center justify-center">
            {scopes.map((id) => {
              const scope = scopeMap.find((s) => s.id === id);
              if (!scope) return null;
              return (
                <Tooltip key={scope.id}>
                  <TooltipTrigger className="flex flex-row justify-center items-center gap-1 rounded-full bg-secondary font-light pl-2 pr-4 py-1 border-border border">
                    <div>{scope.icon}</div>
                    <div className="text-sm text-accent-foreground">
                      {scope.name}
                    </div>
                  </TooltipTrigger>
                  <TooltipContent>{scope.description}</TooltipContent>
                </Tooltip>
              );
            })}
          </div>
        </CardContent>
      )}
      <CardFooter className="flex flex-col items-stretch gap-3">
        <Button
          onClick={handleAuthorize}
          loading={pending || checkedTicket !== ticket}
        >
          {t("authorizeTitle")}
        </Button>
        <Button
          onClick={() => navigate(`/logout${compiledParams}`)}
          disabled={pending}
          variant="outline"
        >
          {t("cancelTitle")}
        </Button>
      </CardFooter>
    </Card>
  );
};
