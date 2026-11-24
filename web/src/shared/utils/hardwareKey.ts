import { m } from '../../paraglide/messages';
import type { DeviceHardwareKeyView, HardwareKeyBacking } from '../api/types';

export const backingLabel = (backing: HardwareKeyBacking): string => {
  switch (backing) {
    case 'software':
      return m.posture_device_hwkey_backing_software();
    case 'tee':
      return m.posture_device_hwkey_backing_tee();
    case 'tpm':
      return m.posture_device_hwkey_backing_tpm();
    case 'secure_enclave':
      return m.posture_device_hwkey_backing_secure_enclave();
    case 'strongbox':
      return m.posture_device_hwkey_backing_strongbox();
  }
};

/**
 * The backing as an admin should read it: the client reports the backing when it registers
 * its key, and only a verified platform attestation proves it.
 */
export const hardwareKeyBackingLabel = (
  hwkey: Pick<DeviceHardwareKeyView, 'backing' | 'attestation_status'>,
): string => {
  const label = backingLabel(hwkey.backing);
  if (hwkey.backing === 'software' || hwkey.attestation_status === 'verified')
    return label;
  return m.posture_device_hwkey_backing_unverified({ backing: label });
};
