import './style.scss';
import { useEffect, useState } from 'react';
import { m } from '../../../../paraglide/messages';
import type { DevicePostureVersionCatalog } from '../../../../shared/api/types';
import {
  closeModal,
  subscribeCloseModal,
  subscribeOpenModal,
} from '../../../../shared/hooks/modalControls/modalsSubjects';
import { ModalName } from '../../../../shared/hooks/modalControls/modalTypes';
import type { OpenCEPostureCheckModal } from '../../../../shared/hooks/modalControls/types';
import { Modal } from '../../../../shared/xguard-ui/components/Modal/Modal';
import { isPresent } from '../../../../shared/xguard-ui/utils/isPresent';
import { PostureCheckForm } from './PostureCheckForm';

export { PostureCheckForm };

const modalName = ModalName.CEPostureCheck;

type Props = {
  locations: { id: number; label: string }[];
  versions: DevicePostureVersionCatalog;
};

export const CEPostureCheckModal = (props: Props) => {
  const [isOpen, setOpen] = useState(false);
  const [modalData, setModalData] = useState<OpenCEPostureCheckModal | null>(null);
  const isEdit = isPresent(modalData?.posture);

  useEffect(() => {
    const openSub = subscribeOpenModal(modalName, (data) => {
      setModalData(data);
      setOpen(true);
    });
    const closeSub = subscribeCloseModal(modalName, () => setOpen(false));
    return () => {
      openSub.unsubscribe();
      closeSub.unsubscribe();
    };
  }, []);

  return (
    <Modal
      id="ce-posture-check-modal"
      title={
        isEdit
          ? m.posture_checks_modal_edit_title()
          : m.posture_checks_modal_create_title()
      }
      isOpen={isOpen}
      onClose={() => setOpen(false)}
      afterClose={() => setModalData(null)}
    >
      {isPresent(modalData) && (
        <PostureCheckForm
          mode="modal"
          posture={modalData.posture}
          locations={props.locations}
          versions={props.versions}
          onSuccess={() => closeModal(modalName)}
          onCancel={() => closeModal(modalName)}
        />
      )}
    </Modal>
  );
};
