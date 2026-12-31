#include "BackgroundWorker.h"
#include <limits>
#include "../../Err/Exception.h"
#include "../../Logger/Log.h"
#include "../../Conn/Connection.h"
#include "../../Conn/ConnectionArgs.h"
#include "../../Cmd/MainWindowCallBack.h"
#include "../../XML/CmdGenerator/ICmdXMLGenerator.h"
#include "../../XML/CmdGenerator/SetRuntimeParaCmdXML.h"
#include "../../Cmd/CmdWrapper.h"
#include "../../Cmd/CmdExecutor.h"
#include "../../Inc/error_code.h"
#include "../../Err/Exception.h"
#include "../../Cmd/DeviceTrackingCmdMacro.h"
#include <QApplication>
#include <cassert>
#include <algorithm>

std::atomic_bool BackgroundWorker::m_interaction_finished(true);

BackgroundWorker::BackgroundWorker(const std::shared_ptr<MainWindowCallBack> mainwindow_callback):
    m_mainwindow_callback(mainwindow_callback),
    m_need_interaction(false),
    m_need_tracking_device(false),
    m_release_connection_after_run(false)
{

}

BackgroundWorker::~BackgroundWorker()
{
    this->terminate();
    this->wait();
    resetCurrentJobStatus();
    slot_reset_common_jobs();
    releaseConnection();
}

void BackgroundWorker::setReleaseConnectionAfterRun(bool release)
{
    m_release_connection_after_run = release;
}

void BackgroundWorker::releaseConnection()
{
    if (m_connection) {
        LOGI("releasing persistent BROM/DA connection");
        m_connection.reset();
    }
}

void BackgroundWorker::setConnArgs(std::shared_ptr<ConnectionArgs> p_conn_args)
{
    m_connArgs = p_conn_args;
}

void BackgroundWorker::setRuntimeParameter(std::shared_ptr<SetRuntimeParaCmdXML> p_runtime_parameter)
{
    m_rumtime_parameter = p_runtime_parameter;
}

void BackgroundWorker::AddCmdJob(const CmdWrapperSPList jobs)
{
    foreach(auto job, jobs) {
        m_jobs.push_back(job);
    }
}

void BackgroundWorker::AddCustomJob(CustomJob job)
{
    if (job) {
        m_custom_jobs.push_back(std::move(job));
    }
}

void BackgroundWorker::addInteractionCmdJob(const CmdWrapperSPList jobs)
{
    foreach(auto job, jobs) {
        m_interaction_jobs.push_back(job);
    }
}

void BackgroundWorker::setNeedInteraction(bool need_interaction)
{
    m_need_interaction = need_interaction;
}

void BackgroundWorker::setNeedTrackingDevice(bool need_tracking)
{
    m_need_tracking_device = need_tracking;
}

void BackgroundWorker::AddCmdJob(std::shared_ptr<CmdWrapper> job)
{
    m_jobs.push_back(job);
}

void BackgroundWorker::slot_reset_common_jobs()
{
    m_connArgs.reset();
    m_rumtime_parameter.reset();
    m_release_connection_after_run = false;
}

void BackgroundWorker::ensureConnection()
{
    assert(m_connArgs);
    assert(m_mainwindow_callback);
    assert(m_rumtime_parameter);
    const QString runtime_signature = m_rumtime_parameter->toCmdString();
    if (m_connection && m_connection->can_reuse(m_connArgs, runtime_signature)) {
        const CONN_END_STAGE connected_stage = m_connection->get_connected_stage();
        const CONN_END_STAGE requested_stage = m_connArgs->get_conn_end_strage();
        if (requested_stage == connected_stage) {
            LOGI("reusing persistent BROM/DA connection: connected_stage=%d requested_stage=%d",
                 static_cast<int>(connected_stage),
                 static_cast<int>(requested_stage));
            return;
        }
        if (connected_stage == CONN_END_STAGE::BROM_STAGE &&
                requested_stage > connected_stage) {
            try {
                m_connection->upgrade_to(m_connArgs, m_rumtime_parameter);
                return;
            } catch (...) {
                m_connection.reset();
                throw;
            }
        }
        LOGI("connection stage changed incompatibly; releasing persistent BROM/DA connection "
             "(connected_stage=%d requested_stage=%d)",
             static_cast<int>(connected_stage),
             static_cast<int>(requested_stage));
        m_connection.reset();
    } else if (m_connection) {
        LOGI("connection config changed; releasing persistent BROM/DA connection");
        m_connection.reset();
    }

    std::shared_ptr<Connection> conn = std::make_shared<Connection>(m_connArgs,
                                                                    m_mainwindow_callback,
                                                                    m_rumtime_parameter);
    conn->connect();
    m_connection = conn;
}

void BackgroundWorker::run()
{
    assert(m_connArgs);
    assert(m_mainwindow_callback);
    assert(m_rumtime_parameter);
    bool isOK = true;
    QString error_msg;
    int error_code = 0;
    QString cmd_name;
    callbacks_struct_t cbs;
    try
    {
        ensureConnection();
        std::shared_ptr<Connection> conn = m_connection;

        m_mainwindow_callback->setupCmdCallbackStruct(&cbs);
        // Custom jobs can execute raw DA commands before run_one_job; keep
        // the progress callback initialized instead of stack garbage.
        cbs.trans.cb_op_progress = &CmdWrapper::cb_operation_process;

#ifdef _INTERNAL_PHONE_TRACKING_MODE
        if (m_need_tracking_device) {
            DeviceTrackingCmdMacro dev_tracking_cmd_macro;
            dev_tracking_cmd_macro.execute(conn, cbs.trans);
        }
#endif

        for (const CustomJob &job : m_custom_jobs) {
            job(conn, &cbs.trans);
        }

        auto run_one_job = [&](const cmd_wrapper_ptr cmd_wrapper)->void {
            assert(cmd_wrapper);
            cmd_name = cmd_wrapper->get_cmd_xml_generator()->getCmdName();
            cbs.trans._this = static_cast<void *>(&cmd_name);
            cbs.trans.cb_op_progress = &CmdWrapper::cb_operation_process;
            CmdExecutor::execute(conn, cmd_wrapper, &cbs.trans);
        };

        std::for_each(m_jobs.cbegin(), m_jobs.cend(), run_one_job);

        if (m_need_interaction) {
            emit signal_user_interaction_mode();

            //do interaction jobs with user
            while (!m_interaction_finished.load()) {
                qApp->processEvents();
            }

            if (m_mainwindow_callback->cb_notify_stop(nullptr)) {
                error_code = E_CANCEL;
                isOK = false;
            }

            std::for_each(m_interaction_jobs.cbegin(), m_interaction_jobs.cend(), run_one_job);
        }
    } catch (const BaseException &e) {
        error_code = e.err_code();
        error_msg = e.err_msg();
        QString context_error_msg = e.err_msg() + QStringLiteral("\n") + e.context();
        LOG("caught BaseException: %s.", qPrintable(context_error_msg));
        isOK = false;
    } catch (const std::exception &e) {
        error_code = std::numeric_limits<int>::max();
        error_msg = e.what();
        LOG("caught std::exception: %s.", qPrintable(error_msg));
        isOK = false;
    } catch (...) {
        error_code = std::numeric_limits<int>::max();
        error_msg = tr("Unknown error ocurred.");
        LOG(qPrintable(error_msg));
        isOK = false;
    }

    if (m_release_connection_after_run) {
        releaseConnection();
    }

    emit signal_current_operation_finished();
    if (isOK) {
        emit signal_current_operation_ok();
    } else {
        emit signal_current_operation_failed(error_code, error_msg);
    }

    resetCurrentJobStatus();
}

void BackgroundWorker::resetCurrentJobStatus()
{
    m_jobs.clear();
    m_custom_jobs.clear();
    CmdWrapper::clearSelfMap();
    m_need_interaction = false;
    m_interaction_finished.store(true);
    m_interaction_jobs.clear();
    m_need_tracking_device = false;
}
