// Authentication API client services connecting React UI to Flask /api/auth routes.
import { apiClient, setAuthToken } from "./api";

export async function loginUser(email: string, password: string): Promise<any> {
  try {
    const res = await apiClient.post("/auth/login", { username: email, email, password });
    if (res.data && res.data.token) {
      setAuthToken(res.data.token);
    }
    return res.data;
  } catch (err: any) {
    return {
      authenticated: false,
      error: err.response?.data?.error || "Login request failed",
    };
  }
}

export async function registerUser(name: string, email: string, password: string): Promise<any> {
  try {
    const res = await apiClient.post("/auth/register", { name, email, password });
    if (res.data && res.data.token) {
      setAuthToken(res.data.token);
    }
    return res.data;
  } catch (err: any) {
    return {
      authenticated: false,
      error: err.response?.data?.error || "Registration request failed",
    };
  }
}

export async function logoutUser(): Promise<any> {
  try {
    const res = await apiClient.post("/auth/logout");
    setAuthToken(null);
    return res.data;
  } catch (err) {
    setAuthToken(null);
    return { authenticated: false, message: "Logged out" };
  }
}

export async function getAuthMe(): Promise<any> {
  try {
    const res = await apiClient.get("/auth/me");
    return res.data;
  } catch (err: any) {
    return { authenticated: false, error: "Unauthenticated" };
  }
}
