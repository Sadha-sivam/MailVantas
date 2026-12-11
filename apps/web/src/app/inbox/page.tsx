'use client';

// Preserve the existing dashboard implementation while providing the documented inbox URL.
// The main dashboard remains the owner of its current triage navigation state.
import DashboardPage from '../page';

export default function InboxPage() {
  return <DashboardPage initialNav="triage" />;
}
