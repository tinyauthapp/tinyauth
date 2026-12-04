import { appContextSchema, type AppContextSchema } from "@/schemas/app-context-schema";
import { createContext, useCallback, useContext } from "react";
import { queryOptions, useQueryClient, useSuspenseQuery } from "@tanstack/react-query";
import axios from "axios";

const appQuery = queryOptions({
  queryKey: ["app"],
  queryFn: async () => {
    const { data } = await axios.get("/api/context/app");
    return appContextSchema.parse(data);
  },
});

type AppContextValue = AppContextSchema & {
  invalidate: () => Promise<AppContextSchema | undefined>;
};

const AppContext = createContext<AppContextValue | null>(null);

export const AppContextProvider = ({
  children,
}: {
  children: React.ReactNode;
}) => {
  const queryClient = useQueryClient();
  const { isFetching, data, error } = useSuspenseQuery(appQuery);
  const invalidate = useCallback(async () => {
    await queryClient.invalidateQueries(
      { queryKey: appQuery.queryKey },
      { cancelRefetch: false, throwOnError: true },
    );
    return queryClient.getQueryData(appQuery.queryKey);
  }, [queryClient]);

  if (error && !isFetching) {
    throw error;
  }

  return (
    <AppContext.Provider value={{ ...data, invalidate }}>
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
