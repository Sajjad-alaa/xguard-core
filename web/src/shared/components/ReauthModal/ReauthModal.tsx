import { useState } from 'react';
import { m } from '../../../paraglide/messages';
import { client } from '../../api/api-client';
import { Button } from '../../xguard-ui/components/Button/Button';
import { Input } from '../../xguard-ui/components/Input/Input';
import { Modal } from '../../xguard-ui/components/Modal/Modal';
import { Controls } from '../Controls/Controls';
import { useReauthStore } from './reauthStore';

/** Asks for the current password or an authenticator code (see `reauthStore`). */
export const ReauthModal = () => {
  const open = useReauthStore((state) => state.open);
  const settle = useReauthStore((state) => state.settle);
  return (
    <Modal
      id="reauth-modal"
      size="small"
      title={m.reauth_title()}
      isOpen={open}
      onClose={() => settle(false)}
    >
      {open && <ReauthForm onDone={settle} />}
    </Modal>
  );
};

const ReauthForm = ({ onDone }: { onDone: (confirmed: boolean) => void }) => {
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  const submit = async () => {
    setPending(true);
    setError(null);
    try {
      await client.post(
        '/auth/reauth',
        password.length > 0 ? { password } : { code: code.trim() },
      );
      onDone(true);
    } catch {
      setError(m.reauth_failed());
    } finally {
      setPending(false);
    }
  };

  return (
    <form
      onSubmit={(event) => {
        event.preventDefault();
        void submit();
      }}
    >
      <p>{m.reauth_explanation()}</p>
      <Input
        type="password"
        label={m.reauth_password()}
        value={password}
        autocomplete="current-password"
        testId="reauth-password"
        onChange={(value) => setPassword(String(value ?? ''))}
      />
      <Input
        label={m.reauth_code()}
        value={code}
        autocomplete="one-time-code"
        testId="reauth-code"
        error={error}
        onChange={(value) => setCode(String(value ?? ''))}
      />
      <Controls>
        <div className="right">
          <Button
            text={m.controls_cancel()}
            variant="secondary"
            disabled={pending}
            onClick={() => onDone(false)}
          />
          <Button
            text={m.reauth_submit()}
            variant="primary"
            testId="reauth-submit"
            loading={pending}
            disabled={password.length === 0 && code.trim().length === 0}
            onClick={() => {
              void submit();
            }}
          />
        </div>
      </Controls>
    </form>
  );
};
