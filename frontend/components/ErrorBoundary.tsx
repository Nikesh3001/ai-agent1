import React from 'react';

interface ErrorBoundaryState {
  hasError: boolean;
  message: string;
}

export class ErrorBoundary extends React.Component<
  { children: React.ReactNode },
  ErrorBoundaryState
> {
  constructor(props: { children: React.ReactNode }) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    const raw = (error?.message || '').trim();
    if (/permission|insufficient|unauthorized/i.test(raw)) {
      return {
        hasError: true,
        message: 'Your session lost access to this workspace view. Please reload or sign in again.',
      };
    }
    return {
      hasError: true,
      message: 'Something unexpected interrupted the workspace. Reload to resume where you left off.',
    };
  }

  override componentDidCatch(error: Error) {
    console.error('Application ErrorBoundary caught:', error);
  }

  override render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen bg-surface text-on-surface flex items-center justify-center p-6">
          <div className="max-w-md w-full p-6 rounded-xl bg-surface-container border border-outline-variant flex flex-col gap-4">
            <div className="flex items-center gap-2.5 text-error">
              <span className="material-symbols-outlined text-2xl" aria-hidden="true">
                error
              </span>
              <h1 className="font-headline text-lg font-semibold text-on-surface">
                Workspace Recovery
              </h1>
            </div>
            <p className="text-sm text-on-surface-variant leading-relaxed">
              {this.state.message}
            </p>
            <button
              type="button"
              onClick={() => {
                this.setState({ hasError: false, message: '' });
                window.location.reload();
              }}
              className="self-start px-4 py-2 rounded-md bg-primary-container text-on-primary-container text-sm font-medium hover:bg-primary hover:text-on-primary transition-colors"
            >
              Reload Workspace
            </button>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
