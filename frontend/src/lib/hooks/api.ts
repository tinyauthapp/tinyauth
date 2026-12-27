import { useAppContext } from "@/context/app-context";
import axios from "axios";
import { useMemo } from "react";

export const useApi = () => {
  const { app: { csrf }, invalidate } = useAppContext();

  return useMemo(() => {
    const api = axios.create({
      baseURL: "/api/",
      allowAbsoluteUrls: false,
      headers: { "x-csrf-token": csrf },
    });

    api.interceptors.response.use(undefined, async (error: unknown) => {
      if (!axios.isAxiosError(error) || error.response?.status !== 403) {
        throw error;
      }

      const context = await invalidate({ refetch: true });
      if (!error.config || !context || context.app.csrf === csrf) {
        throw error;
      }

      error.config.headers.set("x-csrf-token", context.app.csrf);
      // Replay outside this interceptor so a second rejection reaches the caller.
      return axios.request(error.config);
    });

    return api;
  }, [csrf, invalidate]);
};
