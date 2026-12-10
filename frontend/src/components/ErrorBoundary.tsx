import { Component, ErrorInfo, ReactNode } from "react";
import { ErrorState } from "./ErrorState";

interface Props {
  children: ReactNode;
  /** Change this (e.g. the route path) to clear a caught error. */
  resetKey?: unknown;
  fallback?: (error: Error, reset: () => void) => ReactNode;
  /** Label for the default fallback, e.g. the page name. */
  label?: string;
}
interface State { error: Error | null }

/** A throwing child renders an error panel instead of blanking the app. One per route + one around the shell. */
export class ErrorBoundary extends Component<Props, State> {
  state: State = { error: null };

  static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("ErrorBoundary caught:", error, info.componentStack);
  }

  componentDidUpdate(prev: Props) {
    if (this.state.error && prev.resetKey !== this.props.resetKey) this.setState({ error: null });
  }

  reset = () => this.setState({ error: null });

  render() {
    const { error } = this.state;
    if (!error) return this.props.children;
    if (this.props.fallback) return this.props.fallback(error, this.reset);
    return (
      <div className="p-2" data-testid="error-boundary">
        <ErrorState title={`${this.props.label ?? "This page"} hit an unexpected error`}
          error={`${error.message}. The rest of the app keeps working — pick another page or retry.`} onRetry={this.reset} />
      </div>
    );
  }
}
