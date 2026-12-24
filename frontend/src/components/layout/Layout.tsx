import React from 'react';
import { Outlet } from 'react-router-dom';
import { Navbar } from './Navbar';
import { Footer } from './Footer';
import { ErrorBoundary } from '../common/ErrorBoundary';

export const Layout: React.FC = () => {
  return (
    <div className="min-h-screen flex flex-col selection:bg-blue-100 selection:text-blue-900">
      <Navbar />
      <main className="flex-1 flex flex-col">
        <ErrorBoundary fallbackTitle="Workspace Recovery Mode">
          <Outlet />
        </ErrorBoundary>
      </main>
      <Footer />
    </div>
  );
};
