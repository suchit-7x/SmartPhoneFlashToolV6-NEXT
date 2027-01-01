#include "Connection.h"
#include <cassert>
#include <iostream>
#include <memory>

#include "../Inc/CFlashToolAPI.h"
#include "../Inc/error_code.h"
#include "ConnectionArgs.h"
#include "BromSocIdHook.h"
#include "SocIdCertBuilder.h"
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QStringList>
#include <QUuid>
#include "../Cmd/ICmdCallBack.h"
#include "../Cmd/CmdExecutor.h"
#include "../Cmd/CmdWrapper.h"
#include "../Logger/Log.h"
#include "../XML/CmdGenerator/GetHWInfoCmdXML.h"
#include "../XML/CmdGenerator/ReadPartitionCmdXML.h"
#include "../XML/CmdGenerator/SetRuntimeParaCmdXML.h"
#include "../XML/CmdGenerator/WritePartitionCmdXML.h"
#include "../Utility/OptionIniFileMgr.h"
#include "../Utility/Utils.h"
#include "../Utility/version.h"
#include "../Err/Exception.h"
#include "../Err/CFlashToolErrorCode.h"
#include "../Cmd/DASLACmdHandler.h"
#ifdef _WIN32
#include "../Utility/PrintDriverVersion.h"
#include <QThreadPool>
#endif

namespace {

void upsertRootLeaf(QString *xml, const QString &name, const QString &value)
{
    if (!xml || xml->trimmed().isEmpty()) {
        return;
    }
    const QString open_tag = QStringLiteral("<%1>").arg(name);
    const QString close_tag = QStringLiteral("</%1>").arg(name);
    const int start = xml->indexOf(open_tag);
    if (start >= 0) {
        const int end = xml->indexOf(close_tag, start + open_tag.size());
        if (end >= 0) {
            xml->replace(start + open_tag.size(),
                         end - (start + open_tag.size()),
                         value.toHtmlEscaped());
            return;
        }
    }
    const QString leaf = open_tag + value.toHtmlEscaped() + close_tag;
    const int root_close = xml->lastIndexOf(QStringLiteral("</"));
    if (root_close >= 0) {
        xml->insert(root_close, leaf);
    } else {
        xml->append(leaf);
    }
}

// USB identity reported by the device (not the driver friendly name, which is
// localized and can be renamed). MediaTek BROM enumerates as VID_0E8D&PID_0003
// and the preloader VCOM interface as VID_0E8D&PID_2000. The A0/FE wire
// handshake in BromSocIdHook remains the final authority.
#ifndef _WIN32
QString readTrimmedFile(const QString &path)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        return QString();
    }
    return QString::fromLatin1(file.readAll()).trimmed().toLower();
}

QString readUsbIdFromSysfsDir(const QString &dir_path)
{
    QDir probe(dir_path);
    if (!probe.exists()) {
        return QString();
    }
    QString current = probe.canonicalPath();
    for (int depth = 0; depth < 4 && !current.isEmpty(); ++depth) {
        const QString vid = readTrimmedFile(current + QStringLiteral("/idVendor"));
        const QString pid = readTrimmedFile(current + QStringLiteral("/idProduct"));
        if (!vid.isEmpty() && !pid.isEmpty()) {
            return QStringLiteral("vid_%1&pid_%2").arg(vid, pid);
        }
        const int slash = current.lastIndexOf(QLatin1Char('/'));
        if (slash <= 0) {
            break;
        }
        current = current.left(slash);
    }
    return QString();
}

QString resolveUsbIdString(const QByteArray &link)
{
    const QString text = QString::fromLocal8Bit(link);
    if (text.contains(QStringLiteral("vid_"), Qt::CaseInsensitive) &&
            text.contains(QStringLiteral("pid_"), Qt::CaseInsensitive)) {
        return text;
    }

    // Linux libflash returns symbolic links such as "COM:///dev/ttyACM0@/dev/ttyACM0@1-4".
    QString clean = text;
    if (clean.startsWith(QStringLiteral("COM://"), Qt::CaseInsensitive)) {
        clean.remove(0, 6);
    }
#if QT_VERSION >= QT_VERSION_CHECK(5, 14, 0)
    const QStringList parts = clean.split(QLatin1Char('@'), Qt::SkipEmptyParts);
#else
    const QStringList parts = clean.split(QLatin1Char('@'), QString::SkipEmptyParts);
#endif
    for (const QString &part : parts) {
        if (part.contains(QLatin1Char('/'))) {
            const QString tty_name = QFileInfo(part).fileName();
            if (!tty_name.isEmpty()) {
                const QString usb_id = readUsbIdFromSysfsDir(
                        QStringLiteral("/sys/class/tty/%1/device").arg(tty_name));
                if (!usb_id.isEmpty()) {
                    return usb_id;
                }
            }
        } else {
            const QString usb_id = readUsbIdFromSysfsDir(
                    QStringLiteral("/sys/bus/usb/devices/%1").arg(part));
            if (!usb_id.isEmpty()) {
                return usb_id;
            }
        }
    }
    return text;
}
#endif

bool usbIdIndicatesPreloader(const QByteArray &link)
{
#ifdef _WIN32
    const QString text = QString::fromLocal8Bit(link);
#else
    const QString text = resolveUsbIdString(link);
#endif
    return text.contains(QStringLiteral("vid_0e8d&pid_2000"), Qt::CaseInsensitive);
}

bool usbIdIndicatesBrom(const QByteArray &link)
{
#ifdef _WIN32
    const QString text = QString::fromLocal8Bit(link);
#else
    const QString text = resolveUsbIdString(link);
#endif
    return text.contains(QStringLiteral("vid_0e8d&pid_0003"), Qt::CaseInsensitive);
}

} // namespace

Connection::Connection(const std::shared_ptr<ConnectionArgs> conn_args,
                       const std::shared_ptr<ICmdCallBack> mainwindow_callback,
                       const std::shared_ptr<SetRuntimeParaCmdXML> p_runtime_parameter):
    m_conn_args(conn_args),
    m_cmd_callback(mainwindow_callback),
    m_runtime_paramter(p_runtime_parameter),
    m_connected_stage(CONN_END_STAGE::CONN_UNKNOWN)
{
    m_hsession = CFlashToolAPI::cflashtool_create_session();

    //temprary place
    m_conn_da_cmd_wrapper = std::make_shared<CmdWrapper>(std::make_shared<DAGetHWInfoCmdXML>());
}

Connection::~Connection()
{
    CFlashToolAPI::cflashtool_destroy_session(m_hsession);
    if (!m_generated_cert_path.isEmpty()) {
        QFile::remove(m_generated_cert_path);
    }
}

void Connection::connect()
{
    assert(m_conn_args);
    assert(m_cmd_callback);
    assert(CONN_END_STAGE::CONN_UNKNOWN != m_conn_args->get_conn_end_strage());
    assert(COM_PORT_TYPE::COM_PORT_UNKNOWN != m_conn_args->get_com_port_type());

    m_session_signature = m_conn_args->get_session_signature();
    m_runtime_signature = m_runtime_paramter ? m_runtime_paramter->toCmdString() : QString();
    m_connected_stage = CONN_END_STAGE::CONN_UNKNOWN;
    m_soc_id.clear();
    m_soc_id_source.clear();
    m_bootctrl_partition.clear();
    m_active_slot.clear();
    m_is_preloader = false;
    BromSocIdHook::beginSession();
    if (!m_generated_cert_path.isEmpty()) {
        QFile::remove(m_generated_cert_path);
        m_generated_cert_path.clear();
    }

    scan_com_port();
    LOGI("scan device succeed, symbolic_link: %s", m_symbolic_link);

    // Do not use the driver friendly name: it is localized/renamable. Use the
    // device-reported USB VID/PID, and arm the automatic SoC-ID path only for
    // the BROM USB ID. BromSocIdHook additionally verifies the actual A0/FE
    // handshake on the wire and suppresses everything if it sees a preloader.
    const QByteArray link(m_symbolic_link);
    m_is_preloader = usbIdIndicatesPreloader(link);
    const bool brom_usb_id = usbIdIndicatesBrom(link);
    if (m_is_preloader) {
        m_soc_id_source = QStringLiteral("preloader-skipped");
        LOGI("preloader USB id VID_0E8D&PID_2000 detected in %s; automatic SoC-ID cert mint/use and capture skipped",
             m_symbolic_link);
    } else if (brom_usb_id) {
        prepare_soc_id_cert();
    } else {
        m_soc_id_source = QStringLiteral("usb-id-unknown");
        LOGI("unknown USB id in symbolic link %s; automatic SoC-ID cert mint/use disabled",
             m_symbolic_link);
        if (!m_conn_args->get_cert_file().isEmpty()) {
            prepare_soc_id_cert();
        }
    }

    m_da_hw_info.clear();

    conn_brom();
    m_connected_stage = CONN_END_STAGE::BROM_STAGE;

    if (m_conn_args->get_conn_end_strage() > CONN_END_STAGE::BROM_STAGE) {
        conn_da();
        m_connected_stage = m_conn_args->get_conn_end_strage();
    }
#ifdef _WIN32
    this->printDriverVersion();
#endif
}

bool Connection::can_reuse(const std::shared_ptr<ConnectionArgs> &conn_args,
                           const QString &runtime_signature) const
{
    if (!is_connected() || !conn_args) {
        return false;
    }
    if (m_session_signature != conn_args->get_session_signature()) {
        return false;
    }
    if (m_runtime_signature != runtime_signature) {
        LOGI("runtime parameters changed; keeping existing live BROM/DA connection");
    }
    return true;
}

void Connection::upgrade_to(const std::shared_ptr<ConnectionArgs> &conn_args,
                            const std::shared_ptr<SetRuntimeParaCmdXML> &runtime_parameter)
{
    assert(conn_args);
    assert(runtime_parameter);
    const CONN_END_STAGE target_stage = conn_args->get_conn_end_strage();
    if (target_stage <= m_connected_stage) {
        return;
    }
    if (m_connected_stage != CONN_END_STAGE::BROM_STAGE) {
        THROW_APP_EXCEPTION(E_ERROR,
                            QStringLiteral("cannot upgrade existing DA connection stage without reconnect"))
    }
    m_conn_args = conn_args;
    m_runtime_paramter = runtime_parameter;
    m_runtime_signature = runtime_parameter->toCmdString();
    LOGI("upgrading live BROM session to DA stage: %s", qPrintable(m_conn_args->get_flash_mode()));
    conn_da();
    m_connected_stage = target_stage;
}

void Connection::scan_com_port()
{
    LOGI("scan device START.");
    LOGI("com port clue: %s.", m_conn_args->get_com_port_clue().toUtf8().data());
    if (COM_PORT_TYPE::COM_PORT_UART == m_conn_args->get_com_port_type()) {
        LOGI("UART com port, skip scan port!");
#ifdef _WIN32
        strcpy_s(m_symbolic_link, COM_PORT_NAME_MAX_LENGTH, m_conn_args->get_com_port_clue().toUtf8().data());
#else
        strcpy(m_symbolic_link, m_conn_args->get_com_port_clue().toUtf8().data());
#endif
        return ;
    }
    callback_stop_t cb_stop;
    m_cmd_callback->setupStopCallbackStruct(&cb_stop);
    HRESULT hresult = CFlashToolAPI::cflashtool_scan_device(m_conn_args->get_com_port_clue(),
                                                 m_symbolic_link, COM_PORT_NAME_MAX_LENGTH,
                                                 m_conn_args->getTimeout_ms(), &cb_stop);
    if (FAIL(hresult)) {
        QString error_msg = CFlashToolAPI::cflashtool_get_last_error_msg(m_hsession);
        LOGE("scan device com port failed, error code: %d, error msg: %s.",
            static_cast<int>(hresult), qPrintable(error_msg));
        THROW_APP_EXCEPTION(static_cast<int>(hresult), error_msg)
    }
    com_port_status_callback();
}

void Connection::com_port_status_callback()
{
    CB_COM_PORT_STATUS_FUNC cb_comport_status_func = m_cmd_callback->getCBComportStatus();
    if (cb_comport_status_func) {
        cb_comport_status_func(m_symbolic_link);
    }
}

void Connection::prepare_soc_id_cert()
{
    const QString soc_id_hex = m_conn_args->get_soc_id();
    const QString soc_id_file = m_conn_args->get_soc_id_file();
    const bool has_manual_soc_id = !soc_id_hex.isEmpty() || !soc_id_file.isEmpty();
    const QString configured_cert = m_conn_args->get_cert_file();

    // A cert-file supplied in Security Mode is used as-is and wins over the
    // automatic SoC-ID crafting path, even if a manual SoC ID override exists.
    if (!configured_cert.isEmpty()) {
        m_soc_id.clear();
        m_soc_id_source = QStringLiteral("cert-file");
        LOGI("cert-file supplied; using it as-is (automatic SoC-ID craft skipped)");
        return;
    }

    QString error;
    QString package_path;
    QByteArray soc_id;
    if (has_manual_soc_id) {
        package_path = SocIdCertBuilder::findDefaultTemplate(false, &error);
        if (package_path.isEmpty()) {
            LOGE("%s", qPrintable(error));
            THROW_APP_EXCEPTION(E_ERROR, error)
        }
        if (!soc_id_file.isEmpty()) {
            soc_id = SocIdCertBuilder::readSocIdFile(soc_id_file, &error);
        } else {
            soc_id = SocIdCertBuilder::parseSocIdHex(soc_id_hex, &error);
        }
        if (soc_id.isEmpty()) {
            LOGE("SoC ID parse failed: %s", qPrintable(error));
            THROW_APP_EXCEPTION(E_ERROR, error)
        }
        m_soc_id = soc_id;
        m_soc_id_source = QStringLiteral("manual");
        LOGI("using manual SoC ID override (advanced mode): %s",
             qPrintable(QString::fromLatin1(m_soc_id.toHex())));
    }

    QByteArray initial;
    if (has_manual_soc_id) {
        initial = SocIdCertBuilder::patchCertPackage(package_path, soc_id, &error);
        if (initial.isEmpty()) {
            LOGE("cert package patch failed: %s", qPrintable(error));
            THROW_APP_EXCEPTION(E_ERROR, error)
        }
    } else {
        // Placeholder token until flash.dll reads the live 0xE7 SOC_ID during
        // the single BROM connect session; BromSocIdHook rewrites this file
        // before flash.dll opens the cert file. Profile is selected live from
        // EFUSE_10810, so either packaged template can seed the placeholder.
        QString final_error;
        QString ver2_error;
        package_path = SocIdCertBuilder::findDefaultTemplate(false, &final_error);
        if (package_path.isEmpty()) {
            package_path = SocIdCertBuilder::findDefaultTemplate(true, &ver2_error);
        }
        if (package_path.isEmpty()) {
            error = QStringLiteral("%1; %2").arg(final_error, ver2_error);
            LOGE("%s", qPrintable(error));
            THROW_APP_EXCEPTION(E_ERROR, error)
        }
        m_soc_id.clear();
        m_soc_id_source = QStringLiteral("automatic");
        LOGI("automatic SoC-ID placeholder template: %s", qPrintable(package_path));
        initial = SocIdCertBuilder::patchCertPackage(package_path, QByteArray(32, '\0'), &error);
        if (initial.isEmpty()) {
            LOGE("cert package validation failed: %s", qPrintable(error));
            THROW_APP_EXCEPTION(E_ERROR, error)
        }
    }

    // Use a plain QFile closed before connect. QTemporaryFile keeps an internal
    // handle open after close() in Qt 5.14, which makes flash.dll's cert
    // CreateFileW (share mode FILE_SHARE_READ) fail with error 0x20.
    m_generated_cert_path = QDir::tempPath() +
            QStringLiteral("/SPFlashToolV6_socid_%1.cert")
            .arg(QUuid::createUuid().toString(QUuid::WithoutBraces));
    {
        QFile cert_file(m_generated_cert_path);
        if (!cert_file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            const QString message = QStringLiteral("cannot create temporary cert file '%1': %2")
                    .arg(m_generated_cert_path, cert_file.errorString());
            LOGE("%s", qPrintable(message));
            m_generated_cert_path.clear();
            THROW_APP_EXCEPTION(E_ERROR, message)
        }
        if (cert_file.write(initial) != initial.size() || !cert_file.flush()) {
            const QString message = QStringLiteral("cannot write temporary cert file '%1': %2")
                    .arg(m_generated_cert_path, cert_file.errorString());
            cert_file.close();
            QFile::remove(m_generated_cert_path);
            m_generated_cert_path.clear();
            LOGE("%s", qPrintable(message));
            THROW_APP_EXCEPTION(E_ERROR, message)
        }
        cert_file.close();
    }

    if (has_manual_soc_id) {
        const QByteArray soc_id_digest = QCryptographicHash::hash(soc_id, QCryptographicHash::Sha256);
        LOGI("generated SoC-ID-specific cert: template=%s cert=%s sha256=%s xor16=0x%04x "
             "soc_id_sha256=%s token_offset=0xa40 profile=manual",
             qPrintable(package_path),
             qPrintable(m_generated_cert_path),
             qPrintable(SocIdCertBuilder::sha256Hex(initial)),
             static_cast<unsigned int>(SocIdCertBuilder::xor16Le(initial)),
             qPrintable(QString::fromLatin1(soc_id_digest.toHex())));
        return;
    }

    if (!BromSocIdHook::install(m_generated_cert_path, &error)) {
        LOGE("automatic SoC-ID hook install failed: %s", qPrintable(error));
        THROW_APP_EXCEPTION(E_ERROR, error)
    }
    LOGI("automatic SoC-ID capture armed: cert=%s profile=auto(eFuse-selected) "
         "target=auto(live-0xFD-or-local-BootROM)", qPrintable(m_generated_cert_path));
}

void Connection::conn_brom()
{
    callbacks_struct_t cbs;
    m_cmd_callback->setupBromCallbackStruct(&cbs);
    const QString cert_file = !m_generated_cert_path.isEmpty()
            ? m_generated_cert_path
            : m_conn_args->get_cert_file();
    LOGI("connect brom START, connection options: %s,\tauth file: %s,\tcert file: %s.",
        m_conn_args->get_brom_conn_options().toStdString().c_str(),
        m_conn_args->get_auth_file().toStdString().c_str(),
        cert_file.toStdString().c_str());
    if (m_is_preloader) {
        LOGI("preloader session: no automatic cert mint/use and no hook state checks");
    }
    ZHRESULT hresult = CFlashToolAPI::cflashtool_connect_device(m_hsession,
                                                m_symbolic_link,
                                                m_conn_args->get_brom_conn_options(),
                                                m_conn_args->get_auth_file(),
                                                m_is_preloader ? QString() : cert_file,
                                                &cbs);
    // The wire handshake in BromSocIdHook is authoritative: a READY reply to
    // 0xA0 or a preloader version reply to 0xFE means this is not BROM even if
    // the USB-id hint said otherwise.
    const bool hook_preloader = BromSocIdHook::detectedPreloader();
    if (hook_preloader && !m_is_preloader) {
        m_is_preloader = true;
        m_soc_id_source = QStringLiteral("preloader-skipped");
        LOGI("wire handshake reported a preloader; automatic SoC-ID cert mint/use and capture disabled");
    }
    const bool protocol_preloader = m_is_preloader;
    const bool hook_patch_failed = protocol_preloader
            ? false
            : BromSocIdHook::patchFailed();
    const QString hook_error = hook_patch_failed ? BromSocIdHook::lastError() : QString();
    const bool automatic_capture = !protocol_preloader &&
            m_conn_args->get_cert_file().isEmpty() &&
            m_conn_args->get_soc_id().isEmpty() && m_conn_args->get_soc_id_file().isEmpty();
    if (hook_patch_failed) {
        LOGE("automatic SoC-ID cert generation failed: %s", qPrintable(hook_error));
    }
    if (FAIL(hresult)) {
        QString error_msg = CFlashToolAPI::cflashtool_get_last_error_msg(m_hsession);
        if (automatic_capture) {
            LOGI("automatic SoC-ID capture state at connect failure: captured=%s patch_failed=%s "
                 "e0_blocked=%s",
                 BromSocIdHook::wasCaptured() ? "true" : "false",
                 BromSocIdHook::patchFailed() ? "true" : "false",
                 BromSocIdHook::e0Blocked() ? "true" : "false");
        }
        if (hook_patch_failed && !hook_error.isEmpty() &&
                !error_msg.contains(hook_error)) {
            if (!error_msg.isEmpty()) {
                error_msg += QStringLiteral("\n");
            }
            error_msg += hook_error;
        }
        quint32 e0_raw_code = 0;
        if (SocIdCertBuilder::extractE0RejectionCode(error_msg, &e0_raw_code)) {
            const QString classification = SocIdCertBuilder::describeE0Rejection(e0_raw_code);
            LOGE("E0 SLA device rejection: raw_code=0x%04x; %s",
                 static_cast<unsigned int>(e0_raw_code), qPrintable(classification));
            error_msg += QStringLiteral("\n") + classification;
        }
        LOGE("connect brom failed, error code: %d, error msg: %s.",
            static_cast<int>(hresult), qPrintable(error_msg));
        THROW_APP_EXCEPTION(static_cast<int>(hresult), error_msg)
    }
    if (automatic_capture && hook_patch_failed) {
        const QString refusal = hook_error.isEmpty()
                ? QStringLiteral("SPFlash cannot mint a target-specific cert package for this device: "
                                 "automatic SoC-ID cert was not completed. Supply a cert manually "
                                 "in Security Mode > Certification File.")
                : hook_error;
        LOGE("connect brom refused success without completed automatic cert: %s",
             qPrintable(refusal));
        THROW_APP_EXCEPTION(E_ERROR, refusal)
    }
    if (automatic_capture) {
        m_soc_id = BromSocIdHook::capturedSocId();
        m_soc_id_source = m_soc_id.size() == 32
                ? QStringLiteral("live-0xE7")
                : QStringLiteral("automatic-unavailable");
        LOGI("retained live SoC ID for DA HW info: source=%s hex=%s",
             qPrintable(m_soc_id_source),
             qPrintable(QString::fromLatin1(m_soc_id.toHex())));
    }
    LOGI("connect brom successed.");
}

ZHRESULT Connection::conn_da()
{
    callbacks_struct_t cbs;
    m_cmd_callback->setupDACallbackStruct(&cbs);
    std::string flash_xml_path;
    ZHRESULT hresult = E_OK;

    QString cmd_xml = m_runtime_paramter->toCmdString();
    QString flash_mode = m_conn_args->get_flash_mode();
    QString flash_xml = m_conn_args->get_conn_flash_xml_file();
    LOGI("enter DA mode START, flash DA mode: %s,\tflash XML: %s,\truntime parameter XML:\n%s",
        flash_mode.toStdString().c_str(),
        flash_xml.toStdString().c_str(),
        cmd_xml.toStdString().c_str());
    hresult = CFlashToolAPI::cflashtool_enter_mode(m_hsession, flash_mode, flash_xml, cmd_xml, &cbs.trans);
    if (FAIL(hresult)) {
        QString error_msg = CFlashToolAPI::cflashtool_get_last_error_msg(m_hsession);
        LOGE("enter DA mode failed, error code: %d, error msg: %s.",
            static_cast<int>(hresult), qPrintable(error_msg));
        THROW_APP_EXCEPTION(static_cast<int>(hresult), error_msg)
    }
    LOGI("enter DA mode successed.");

    //DA SLA cmd should be the first cmd to execute after connected DA
    std::shared_ptr<DASLACmdHandler> dasla_handler = std::make_shared<DASLACmdHandler>();
    dasla_handler->DASLAVerify(shared_from_this());

    LOG("get DA HW info start");
    CmdExecutor::execute(shared_from_this(), m_conn_da_cmd_wrapper, &cbs.trans);
    const std::shared_ptr<DAGetHWInfoCmdXML> sp_da_get_hw_info_cmd_xml =
            std::dynamic_pointer_cast<DAGetHWInfoCmdXML>(m_conn_da_cmd_wrapper->get_cmd_xml_generator());
    assert(sp_da_get_hw_info_cmd_xml);
    m_da_hw_info = sp_da_get_hw_info_cmd_xml->getCmdValue();
    readAndInjectBootInfo(&cbs.trans);
    CB_DA_CONNECTED_FUNC da_connected_func = m_cmd_callback->getCBDAConnect();
    if (da_connected_func) {
        da_connected_func(m_da_hw_info);
    }
    return hresult;
}

bool Connection::executeRawCommand(const QString &cmd_name, const QString &cmd_xml,
                                   const callback_transfer_t *callbacks,
                                   QString *error) const
{
    LOG("current command name: %s,\tcommand XML:\n%s",
        qPrintable(cmd_name), cmd_xml.toStdString().c_str());
    HRESULT hresult = CFlashToolAPI::cflashtool_execute_command(m_hsession, cmd_xml, callbacks);
    if (FAIL(hresult)) {
        const QString error_msg = CFlashToolAPI::cflashtool_get_last_error_msg(m_hsession);
        LOGE("%s command execute failed, return error code: %d, error msg: %s.",
             qPrintable(cmd_name), static_cast<int>(hresult), qPrintable(error_msg));
        if (error) {
            *error = error_msg.isEmpty()
                    ? QStringLiteral("command failed with error code %1").arg(static_cast<int>(hresult))
                    : error_msg;
        }
        return false;
    }
    LOGI("%s command execute successed.", qPrintable(cmd_name));
    return true;
}

bool Connection::readBootControlFromPartition(const QString &part,
                                              const callback_transfer_t *callbacks,
                                              QByteArray *bootctrl,
                                              QString *error) const
{
    try {
        ReadPartitionCmdXML read_cmd;
        read_cmd.setPartition(part);
        read_cmd.setFileType(FILE_TYPE::MEMORY_FILE);
        const QString xml = read_cmd.toCmdString();
        QString exec_error;
        if (!executeRawCommand(read_cmd.getCmdName(), xml, callbacks, &exec_error)) {
            if (error) {
                *error = exec_error;
            }
            return false;
        }
        const QByteArray raw = read_cmd.getCmdXMLData();
        QByteArray parsed;
        if (!BootCtrl::parse(raw, &parsed)) {
            if (error) {
                *error = QStringLiteral("no valid BootControl at 0x800");
            }
            return false;
        }
        if (bootctrl) {
            *bootctrl = parsed;
        }
        LOGI("BootControl read from %s at offset 0x800: active_slot=%s "
             "slot0=0x%04x slot1=0x%04x suffix=%s",
             qPrintable(part),
             qPrintable(BootCtrl::slotName(BootCtrl::activeSlot(parsed))),
             static_cast<unsigned int>(static_cast<quint8>(parsed.at(12)) |
                                       (static_cast<quint16>(static_cast<quint8>(parsed.at(13))) << 8)),
             static_cast<unsigned int>(static_cast<quint8>(parsed.at(14)) |
                                       (static_cast<quint16>(static_cast<quint8>(parsed.at(15))) << 8)),
             qPrintable(QString::fromLatin1(parsed.left(4).toHex())));
        return true;
    } catch (const BaseException &e) {
        if (error) {
            *error = e.err_msg();
        }
    } catch (const std::exception &e) {
        if (error) {
            *error = QString::fromStdString(e.what());
        }
    } catch (...) {
        if (error) {
            *error = QStringLiteral("unknown read failure");
        }
    }
    return false;
}

bool Connection::readBootControlFromDevice(const callback_transfer_t *callbacks,
                                           QString *partition, QByteArray *bootctrl,
                                           QString *error) const
{
    const QStringList candidates = {QStringLiteral("misc"), QStringLiteral("para")};
    QStringList errors;
    for (const QString &part : candidates) {
        QString part_error;
        if (readBootControlFromPartition(part, callbacks, bootctrl, &part_error)) {
            if (partition) {
                *partition = part;
            }
            return true;
        }
        errors << QStringLiteral("%1: %2").arg(part, part_error);
    }
    if (error) {
        *error = errors.join(QStringLiteral("; "));
    }
    return false;
}

QString Connection::socIdDisplayValue() const
{
    if (m_soc_id.size() == 32) {
        return QString::fromLatin1(m_soc_id.toHex());
    }
    if (m_soc_id_source == QStringLiteral("cert-file")) {
        return QStringLiteral("unavailable (cert-file supplied)");
    }
    return QStringLiteral("unavailable");
}

void Connection::injectDaInfoLeaves()
{
    upsertRootLeaf(&m_da_hw_info, QStringLiteral("soc_id"), socIdDisplayValue());
    if (m_active_slot.isEmpty()) {
        upsertRootLeaf(&m_da_hw_info, QStringLiteral("active_slot"),
                       QStringLiteral("unavailable"));
    } else {
        upsertRootLeaf(&m_da_hw_info, QStringLiteral("active_slot"), m_active_slot);
    }
}

void Connection::readAndInjectBootInfo(const callback_transfer_t *callbacks)
{
    QString partition;
    QByteArray bootctrl;
    QString error;
    if (readBootControlFromDevice(callbacks, &partition, &bootctrl, &error)) {
        m_bootctrl_partition = partition;
        m_active_slot = BootCtrl::slotName(BootCtrl::activeSlot(bootctrl));
    } else {
        m_bootctrl_partition.clear();
        m_active_slot.clear();
        LOGW("read BootControl for DA HW info failed: %s", qPrintable(error));
    }
    LOGI("DA HW info extra fields: soc_id_source=%s soc_id=%s active_slot=%s bootctrl_partition=%s",
         qPrintable(m_soc_id_source), qPrintable(socIdDisplayValue()),
         qPrintable(m_active_slot.isEmpty() ? QStringLiteral("unavailable") : m_active_slot),
         qPrintable(m_bootctrl_partition));
    injectDaInfoLeaves();
}

bool Connection::setActiveSlot(BootCtrl::Slot slot,
                               const callback_transfer_t *callbacks,
                               QString *error)
{
    if (m_connected_stage < CONN_END_STAGE::FIRST_DA_STAGE) {
        if (error) {
            *error = QStringLiteral("device is not in DA mode");
        }
        return false;
    }

    QString partition;
    QByteArray bootctrl;
    QString read_error;
    if (!readBootControlFromDevice(callbacks, &partition, &bootctrl, &read_error)) {
        if (error) {
            *error = QStringLiteral("cannot read BootControl from misc/para: %1").arg(read_error);
        }
        return false;
    }

    const BootCtrl::Slot current = BootCtrl::activeSlot(bootctrl);
    const QString desired_name = BootCtrl::slotName(slot);
    if (current == slot) {
        m_bootctrl_partition = partition;
        m_active_slot = desired_name;
        injectDaInfoLeaves();
        LOGI("active boot slot already %s in %s; no write needed",
             qPrintable(desired_name), qPrintable(partition));
        return true;
    }

    // Fail closed. A raw CMD:WRITE-PARTITION of misc/para is rejected at
    // CMD:END with "Security deny [misc] Signature(Entity) invalid." after the
    // DA has already erased/zeroed the partition. Do not attempt that write
    // until an authenticated slot-change path or a verified DA policy patch is
    // available and hardware-validated.
    if (error) {
        *error = QStringLiteral(
                "active boot slot change is disabled: this DA rejects unsigned "
                "misc/para writes with \"Security deny [misc] Signature(Entity) invalid.\" "
                "and zeroes the partition before rejecting at CMD:END. Use the OS/fastboot "
                "slot switch until an authenticated write path is available.");
    }
    LOGW("refusing active slot write to %s: current=%s requested=%s; "
         "raw misc/para writes are unsafe on this DA",
         qPrintable(partition), qPrintable(BootCtrl::slotName(current)),
         qPrintable(desired_name));
    return false;
}

#ifdef _WIN32
void Connection::printDriverVersion() const
{
    if(OptionIniFileMgr::getInstance()->getPrint_driver_version()) {
        PrintDriverVersion *driver_version = new PrintDriverVersion();
        // QThreadPool takes ownership and deletes 'driver_version' instance automatically
        QThreadPool::globalInstance()->start(driver_version);
    }
}
#endif
