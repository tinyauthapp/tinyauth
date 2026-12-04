import { useAppContext } from "@/context/app-context";
import axios from "axios";
import { useMemo } from "react";

export const useApi = () => {
  const { app: { csrf } } = useAppContext();
  return useMemo(() => axios.create({
    baseURL: "/api/",
    allowAbsoluteUrls: false,
    headers: { "x-csrf-token": csrf },
  }), [csrf]);
};
