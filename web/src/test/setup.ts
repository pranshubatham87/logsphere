import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach, vi } from "vitest";
import { api } from "../api/client";
import { clearPendingInvitation } from "../lib/pending";
import { resetTakenToken } from "../lib/safe";

afterEach(() => {
  cleanup();
  api.endSession(false);
  clearPendingInvitation();
  resetTakenToken();
  vi.unstubAllGlobals();
  vi.useRealTimers();
  window.history.replaceState(null, "", "/");
});
