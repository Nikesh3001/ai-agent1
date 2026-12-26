import React from 'react';

interface WelcomeScreenProps {
  userName: string;
  onStartTeacher?: () => void;
}

function getTimeGreeting(): string {
  const hour = new Date().getHours();
  if (hour < 12) return 'Good morning';
  if (hour < 18) return 'Good afternoon';
  return 'Good evening';
}

export const WelcomeScreen: React.FC<WelcomeScreenProps> = ({ userName, onStartTeacher }) => {
  const firstName = userName.trim().split(/\s+/)[0] || '';
  const greeting = getTimeGreeting();

  return (
    <section
      aria-label="Welcome"
      className="max-w-3xl mx-auto py-10 sm:py-12 flex flex-col items-center text-center gap-6"
    >
      <div className="flex flex-col items-center gap-2">
        <div className="w-12 h-12 rounded-xl bg-primary-container/30 border border-outline-variant flex items-center justify-center">
          <span className="material-symbols-outlined text-[28px] text-primary" aria-hidden="true">
            auto_awesome
          </span>
        </div>
        <h1 className="font-headline text-[28px] leading-[34px] md:text-[40px] md:leading-[48px] tracking-[-0.75px] font-semibold text-on-surface text-balance">
          {firstName ? `${greeting}, ${firstName}` : greeting}
        </h1>
        <p className="font-body text-[16px] leading-[26px] text-on-surface-variant max-w-prose text-pretty">
          Ask a question, learn step by step with AI Teacher, or launch an agent task.
        </p>
      </div>

      {onStartTeacher && (
        <button
          type="button"
          onClick={onStartTeacher}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-surface-container-high border border-outline-variant hover:border-primary/50 hover:bg-surface-container-highest text-sm font-medium text-on-surface transition-colors"
        >
          <span className="material-symbols-outlined text-[18px] text-primary" aria-hidden="true">
            school
          </span>
          <span>Start AI Teacher</span>
          <span className="text-xs text-on-surface-variant hidden sm:inline">
            · 9 modes &amp; Telugu
          </span>
        </button>
      )}
    </section>
  );
};
