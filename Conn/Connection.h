#ifndef CONNECTION_H
#define CONNECTION_H

#include <memory>
#include <QByteArray>
#include <QString>

#include "../Inc/CFlashToolTypes.h"
#include "../Inc/Flash.Mode.Struct.h"
#include "BootCtrl.h"

class ConnectionArgs;
class ICmdCallBack;
class CmdWrapper;
class BromGetHWInfoCmdXML;
class DAGetHWInfoCmdXML;
class SetRuntimeParaCmdXML;

#define COM_PORT_NAME_MAX_LENGTH 512

class Connection: public std::enable_shared_from_this<Connection>
{
public:
    Connection(const std::shared_ptr<ConnectionArgs> conn_args,
               const std::shared_ptr<ICmdCallBack> mainwindow_callback,
               const std::shared_ptr<SetRuntimeParaCmdXML> p_runtime_parameter);
    virtual ~Connection();

    void connect();
    void upgrade_to(const std::shared_ptr<ConnectionArgs> &conn_args,
                    const std::shared_ptr<SetRuntimeParaCmdXML> &runtime_parameter);

    inline HSESSION get_hsession() const { return m_hsession; }
    QString getDAHWInfo() const { return m_da_hw_info; }
    CONN_END_STAGE get_connected_stage() const { return m_connected_stage; }
    bool is_connected() const { return m_connected_stage != CONN_END_STAGE::CONN_UNKNOWN; }
    bool can_reuse(const std::shared_ptr<ConnectionArgs> &conn_args,
                   const QString &runtime_signature) const;
    bool setActiveSlot(BootCtrl::Slot slot,
                       const callback_transfer_t *callbacks,
                       QString *error = nullptr);

private:
#ifdef _WIN32
    void printDriverVersion() const;
#endif
    void scan_com_port();
    void com_port_status_callback();
    void prepare_soc_id_cert();
    void conn_brom();
    ZHRESULT conn_da();
    bool executeRawCommand(const QString &cmd_name, const QString &cmd_xml,
                           const callback_transfer_t *callbacks,
                           QString *error) const;
    bool readBootControlFromPartition(const QString &part,
                                      const callback_transfer_t *callbacks,
                                      QByteArray *bootctrl,
                                      QString *error) const;
    bool readBootControlFromDevice(const callback_transfer_t *callbacks,
                                   QString *partition, QByteArray *bootctrl,
                                   QString *error) const;
    void readAndInjectBootInfo(const callback_transfer_t *callbacks);
    QString socIdDisplayValue() const;
    void injectDaInfoLeaves();

private:
    std::shared_ptr<ConnectionArgs> m_conn_args;
    std::shared_ptr<ICmdCallBack> m_cmd_callback;
    std::shared_ptr<CmdWrapper> m_conn_da_cmd_wrapper;
    std::shared_ptr<SetRuntimeParaCmdXML> m_runtime_paramter;
    QString m_generated_cert_path;
    HSESSION m_hsession;
    QString m_session_signature;
    QString m_runtime_signature;
    CONN_END_STAGE m_connected_stage;

    char m_symbolic_link[COM_PORT_NAME_MAX_LENGTH] = {0};
    bool m_is_preloader = false;
    QString m_da_hw_info;
    QByteArray m_soc_id;
    QString m_soc_id_source;
    QString m_bootctrl_partition;
    QString m_active_slot;
};

#endif // CONNECTION_H
