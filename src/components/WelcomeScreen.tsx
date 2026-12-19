import React from 'react';
import { ToolId } from '../types';

interface WelcomeScreenProps {
  userName: string;
  onSelectStarter?: (prompt: string, suggestedTool?: ToolId) => void;
}

function getTimeGreeting(): string {
  const hour = new Date().getHours();
  if (hour < 12) return 'Good morning';
  if (hour < 18) return 'Good afternoon';
  return 'Good evening';
}

export const WelcomeScreen: React.FC<WelcomeScreenProps> = ({ userName }) => {
  const firstName = userName.trim().split(/\s+/)[0] || 'Elena';
  const greeting = getTimeGreeting();

  return (
    <section
      aria-label="Welcome"
      className="max-w-3xl mx-auto py-10 sm:py-12 flex flex-col items-center text-center gap-8"
    >
      <div className="flex flex-col items-center gap-2">
        <div className="w-12 h-12 rounded-xl bg-primary-container/30 border border-outline-variant flex items-center justify-center">
          <span className="material-symbols-outlined text-[28px] text-primary" aria-hidden="true">
            auto_awesome
          </span>
        </div>
        <h1 className="font-headline text-[28px] leading-[34px] md:text-[40px] md:leading-[48px] tracking-[-0.75px] font-semibold text-on-surface text-balance">
          {greeting}, {firstName}
        </h1>
        <p className="font-body text-[16px] leading-[26px] text-on-surface-variant max-w-prose text-pretty">
          Ask a question, launch a multi-step agent task, or attach files to analyze.
        </p>
      </div>
    </section>
  );
};
