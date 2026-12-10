import { useMemo } from "react";
import { createBrowserRouter, RouterProvider } from "react-router-dom";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { MeProvider } from "./context/Me";
import { ThemeProvider } from "./context/Theme";
import { ROUTES } from "./routes";

export default function App() {
  const router = useMemo(() => createBrowserRouter(ROUTES), []);
  return (
    <ErrorBoundary label="The app">
      <ThemeProvider>
        <MeProvider>
          <RouterProvider router={router} />
        </MeProvider>
      </ThemeProvider>
    </ErrorBoundary>
  );
}
