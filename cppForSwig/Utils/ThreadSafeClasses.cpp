#include "ThreadSafeClasses.h"
#include <Utils/log.h>

using namespace Armory;
using namespace Armory::Threading;

////////////////////////////////////////////////////////////////////////////////
// ThreadPool
ThreadPool::ThreadPool(uint32_t threadCount) :
   threadCount_{threadCount}
{
   run_.store(false, std::memory_order_relaxed);
}

ThreadPool::~ThreadPool()
{
   shutdown();
}

void ThreadPool::shutdown()
{
   //shutdown the pool
   {
      std::unique_lock<std::mutex> lock{mu_};
      run_.store(false, std::memory_order_relaxed);
   }

   //wake all workers
   cv_.notify_all();

   //wait on worker threads
   for (auto& thr : threadIds_) {
      if (thr.joinable()) {
         thr.join();
      }
   }

   std::unique_lock<std::mutex> lock{mu_};
   threadIds_.clear();
}

uint32_t ThreadPool::threadCount() const
{
   return threadCount_;
}

////////
// running tasks & jobs
void ThreadPool::run()
{
   run_.store(true, std::memory_order_relaxed);

   //start all workers
   threadIds_.reserve(threadCount_);
   for (uint32_t i = 0; i < threadCount_; i++) {
      threadIds_.emplace_back(std::thread([this](){ worker(); }));
   }
}

void ThreadPool::worker()
{
   std::unique_lock<std::mutex> lock{mu_};
   while (run_.load(std::memory_order_relaxed)) {
      try {
         //look for a job
         auto job = getJob();

         //unlock, wake another thread & run the job
         lock.unlock();
         cv_.notify_one();
         auto finality = job->run();

         //job is done, relock
         lock.lock();

         //what to do with the task now?
         switch (finality)
         {
            case Job::Finality::JOB_STILL_RUNNING:
               break;

            case Job::Finality::JOB_DONE_CONTINUE_TASK:
            {
               //job is done but task needs more work still
               if (!rescheduleTask(job->taskId)) {
                  LOGERR << std::format("job \"{}\" for task {} failed a reschedule.",
                     job->name, job->taskId);
               }
               break;
            }

            case Job::Finality::JOB_FAILURE:
            {
               //job failed, retire and fail the task
               retireTask(std::move(job), false);
               break;
            }

            case Job::Finality::JOB_DONE_TASK_DONE:
            {
               //task is done, retire it
               retireTask(std::move(job), true);
               break;
            }
         }
      } catch (const NoJob&) {
         //either no task has a job for us, or there are no tasks queued
         //at any rate, wait for a new task
         cv_.wait(lock);
      }
   }
}

////////
// task queueing
void ThreadPool::queueTask(TaskId taskId)
{
   auto& task = taskMap_.at(taskId);
   auto newPrio = task.first->getPriority();
   priorityQueues_[(int)newPrio].emplace(taskId);
   task.second = newPrio;
}

void ThreadPool::unqueueTask(TaskId taskId)
{
   auto& task = taskMap_.at(taskId);
   if (task.second >= Task::Priority::_COUNT) {
      //task isn't queued atm
      return;
   }
   priorityQueues_[(int)task.second].erase(taskId);
   task.second = Task::Priority::_COUNT;
}

////////
// task scheduling
void ThreadPool::scheduleTask(std::unique_ptr<Task> task)
{
   if (task == nullptr) {
      LOGERR << "tried to schedule a null task";
      return;
   }
   auto taskId = task->getId();

   //this is a public method, we need the lock before updating the queue
   std::unique_lock<std::mutex> lock{mu_};
   if (taskMap_.count(taskId)) {
      LOGERR << std::format("already have a task scheduled for id {}",
         taskId);
      return;
   }
   taskMap_.emplace(taskId, std::make_pair(
      std::move(task), Task::Priority::_COUNT));
   queueTask(taskId);

   //wake up workers
   lock.unlock();
   cv_.notify_all();
}

bool ThreadPool::rescheduleTask(TaskId taskId)
{
   //do we know this task?
   auto taskIter = taskMap_.find(taskId);
   if (taskIter == taskMap_.end()) {
      return false;
   }
   /*
   Jobs can complete before maxing out on workers. Get job will unqueue a task
   under those circumstances, so before queuing the task again, we first make
   sure it is removed from the previous priority queue.
   */
   unqueueTask(taskId);
   queueTask(taskId);
   const auto* theTaskPtr = taskIter->second.first.get();

   //does this task need to queue a new task?
   if (theTaskPtr->haveAnotherTask()) {
      auto newTask = theTaskPtr->getNextTask();
      if (newTask != nullptr) {
         auto newTaskId = newTask->getId();
         taskMap_.emplace(newTaskId, std::make_pair(
            std::move(newTask), Task::Priority::_COUNT));
         queueTask(newTaskId);
      }
   }

   //wake up workers
   cv_.notify_all();
   return true;
}

////////
void ThreadPool::retireTask(std::unique_ptr<Job> job, bool jobSuccesful)
{
   auto taskIter = taskMap_.find(job->taskId);
   if (taskIter == taskMap_.end()) {
      LOGWARN << std::format("tried to retire an unknown task: {}",
         job->taskId);
      return;
   }
   unqueueTask(job->taskId);

   if (!jobSuccesful) {
      taskIter->second.first->setFailure(std::format(
         "task {} failed at job \"{}\"",
         job->taskId, job->name));
   }

   //and the task map
   taskMap_.erase(taskIter);
}

////////
// selecting tasks & jobs
std::unique_ptr<Job> ThreadPool::getJob()
{
   if (taskMap_.empty()) {
      throw NoJob{};
   }

   //iterate over priority queues, from highest to lowest
   for (int i = (int)Task::Priority::_COUNT - 1;
      i >= (int)Task::Priority::LOWEST;
      --i) {
      auto queue = priorityQueues_[i];
      if (queue.empty()) {
         continue;
      }

      //query tasks for a job, in descending TaskId order
      auto taskIdIter = queue.begin();
      while (taskIdIter != queue.end()) {
         auto& taskPair = taskMap_.at(*taskIdIter);
         auto jobPair = taskPair.first->getJob();
         if (jobPair.second == false) {
            //task has enough workers subscribed, remove it from queue
            unqueueTask(*taskIdIter);
         }
         if (jobPair.first != nullptr) {
            //task gave us a job, return to caller
            return std::move(jobPair.first);
         }
         ++taskIdIter;
      }
   }

   //could not get any jobs
   throw NoJob{};
}

////////////////////////////////////////////////////////////////////////////////
// Job
Job::Job(TaskId id, const std::string& n) :
   taskId{id}, name{n}
{}

Job::~Job()
{}

////////////////////////////////////////////////////////////////////////////////
// Task
uint32_t Task::taskIdCounter = 0;

Task::Task() :
   id_{taskIdCounter++}
{}

Task::~Task()
{}

TaskId Task::getId() const
{
   return id_;
}
