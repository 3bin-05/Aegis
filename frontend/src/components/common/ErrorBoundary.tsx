import React from 'react';
import { AlertCircle, RefreshCw } from 'lucide-react';

interface ErrorBoundaryProps {
  children: React.ReactNode;
  fallbackTitle?: string;
  compact?: boolean;
}

interface ErrorBoundaryState {
  hasError: boolean;
  errorMessage: string;
}

/**
 * Production React Error Boundary preventing malformed telemetry payloads
 * or rendering faults in one panel/card from white-screening the split UI.
 */
export class ErrorBoundary extends React.Component<ErrorBoundaryProps, ErrorBoundaryState> {
  constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = { hasError: false, errorMessage: '' };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return {
      hasError: true,
      errorMessage: error?.message || 'Unexpected rendering error.',
    };
  }

  componentDidCatch(error: Error, info: React.ErrorInfo): void {
    console.error('[AEGIS ErrorBoundary]', error, info.componentStack);
  }

  handleReset = () => {
    this.setState({ hasError: false, errorMessage: '' });
  };

  render() {
    if (this.state.hasError) {
      const { fallbackTitle = 'Panel Rendering Fallback', compact = false } = this.props;
      return (
        <div
          className={`w-full rounded-xl border-[1.5px] border-dashed border-black bg-white/90 text-black flex flex-col items-start justify-center gap-2 ${
            compact ? 'p-3.5 text-xs' : 'p-5 text-xs h-full'
          }`}
          role="alert"
        >
          <div className="flex items-center gap-2 font-bold uppercase tracking-wider text-black">
            <AlertCircle className="w-4 h-4 shrink-0" />
            <span>{fallbackTitle}</span>
          </div>
          <p className="text-slate-700 leading-snug">
            A display component encountered unexpected data and safely degraded.
          </p>
          <button
            type="button"
            onClick={this.handleReset}
            className="inline-flex items-center gap-1.5 px-3 py-1 rounded-lg bg-black text-white text-[11px] font-bold hover:bg-neutral-800 transition-colors"
          >
            <RefreshCw className="w-3 h-3" />
            <span>Retry View</span>
          </button>
        </div>
      );
    }

    return this.props.children;
  }
}
