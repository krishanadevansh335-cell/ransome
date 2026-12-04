// API Service Layer utilizing Axios with JWT token management and base URL configuration.
/// <reference types="vite/client" />
import axios from "axios";

export const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:5000/api";

export const apiClient = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    "Content-Type": "application/json",
  },
  timeout: 10000,
});

export function setAuthToken(token: string | null) {
  if (token) {
    localStorage.setItem("auth_token", token);
    apiClient.defaults.headers.common["Authorization"] = `Bearer ${token}`;
  } else {
    localStorage.removeItem("auth_token");
    delete apiClient.defaults.headers.common["Authorization"];
  }
}

export function getAuthToken(): string | null {
  return localStorage.getItem("auth_token");
}

// Initialize auth header if token exists in storage
const initialToken = getAuthToken();
if (initialToken) {
  apiClient.defaults.headers.common["Authorization"] = `Bearer ${initialToken}`;
}

export async function request(path: string, options: any = {}): Promise<any> {
  const method = (options.method || "GET").toLowerCase();
  try {
    const response = await apiClient({
      url: path,
      method,
      data: options.body ? (typeof options.body === "string" ? JSON.parse(options.body) : options.body) : options.data,
      params: options.params,
      headers: options.headers,
    });
    return response.data;
  } catch (err: any) {
    if (err.response && err.response.data) {
      return err.response.data;
    }
    throw new Error(err.message || `API request failed for ${path}`);
  }
}
