// SPDX-License-Identifier: MIT
// Bounded multi-producer / multi-consumer queue with explicit close():
// producers block when full (back-pressure); consumers block when empty and
// return nullopt only once the queue is closed AND drained. No sleeps, no lost items.
#pragma once

#include <condition_variable>
#include <cstddef>
#include <deque>
#include <mutex>
#include <optional>
#include <utility>

namespace apa {

template <class T>
class BoundedQueue {
public:
    explicit BoundedQueue(std::size_t capacity) : capacity_(capacity ? capacity : 1) {}

    // Blocks while full. Returns false (and drops the item) only if the queue was closed.
    bool push(T item) {
        std::unique_lock<std::mutex> lock(mutex_);
        not_full_.wait(lock, [this] { return items_.size() < capacity_ || closed_; });
        if (closed_) return false;
        items_.push_back(std::move(item));
        lock.unlock();
        not_empty_.notify_one();
        return true;
    }

    // Blocks while empty; nullopt once closed and empty.
    std::optional<T> pop() {
        std::unique_lock<std::mutex> lock(mutex_);
        not_empty_.wait(lock, [this] { return !items_.empty() || closed_; });
        if (items_.empty()) return std::nullopt;
        T item = std::move(items_.front());
        items_.pop_front();
        lock.unlock();
        not_full_.notify_one();
        return item;
    }

    // Non-blocking variants.
    bool tryPush(T item) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (closed_ || items_.size() >= capacity_) return false;
            items_.push_back(std::move(item));
        }
        not_empty_.notify_one();
        return true;
    }
    std::optional<T> tryPop() {
        std::optional<T> out;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (items_.empty()) return std::nullopt;
            out = std::move(items_.front());
            items_.pop_front();
        }
        not_full_.notify_one();
        return out;
    }

    // Signals that no more items will be pushed. Consumers drain the remaining items.
    void close() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            closed_ = true;
        }
        not_empty_.notify_all();
        not_full_.notify_all();
    }

    [[nodiscard]] bool closed() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return closed_;
    }
    [[nodiscard]] std::size_t size() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return items_.size();
    }
    [[nodiscard]] std::size_t capacity() const noexcept { return capacity_; }

private:
    const std::size_t capacity_;
    mutable std::mutex mutex_;
    std::condition_variable not_empty_;
    std::condition_variable not_full_;
    std::deque<T> items_;
    bool closed_ = false;
};

// Counting semaphore used to bound the number of packets in flight across the pipeline.
class Credits {
public:
    explicit Credits(std::size_t count) : available_(count) {}
    void acquire() {
        std::unique_lock<std::mutex> lock(mutex_);
        cv_.wait(lock, [this] { return available_ > 0 || released_all_; });
        if (available_ > 0) --available_;
    }
    void release(std::size_t n = 1) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            available_ += n;
        }
        cv_.notify_all();
    }
    // Wakes every waiter (used on cancellation).
    void releaseAll() {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            released_all_ = true;
        }
        cv_.notify_all();
    }

private:
    std::mutex mutex_;
    std::condition_variable cv_;
    std::size_t available_;
    bool released_all_ = false;
};

}  // namespace apa
