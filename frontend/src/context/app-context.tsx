import { appContextSchema, type AppContextSchema } from "@/schemas/app-context-schema";
import { createContext, useCallback, useContext } from "react";
import { queryOptions, useSuspenseQuery } from "@tanstack/react-query";
import axios from "axios";

const appQuery = queryOptions({
  queryKey: ["app"],
  queryFn: async ({ signal }) => {
    const { data } = await axios.get("/api/context/app", { signal });
    return appContextSchema.parse(data);
  },
});

type AppContextValue = AppContextSchema & {
  refresh: () => Promise<AppContextSchema | undefined>;
};

const AppContext = createContext<AppContextValue | null>(null);

export const AppContextProvider = ({
  children,
}: {
  children: React.ReactNode;
}) => {
  const { isFetching, data, error, refetch } = useSuspenseQuery(appQuery);
  const refresh = useCallback(async () => {
    // A request started before the 403 may still carry the expired cookie.
    const result = await refetch({ cancelRefetch: true, throwOnError: true });
    return result.data;
  }, [refetch]);

  if (error && !isFetching) {
    throw error;
  }

  return (
    <AppContext.Provider value={{ ...data, refresh }}>
      {children}
    </AppContext.Provider>
  );
};

export const useAppContext = () => {
  const context = useContext(AppContext);

  if (!context) {
    throw new Error("useAppContext must be used within an AppContextProvider");
  }

  return context;
};
